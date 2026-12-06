// Command nabuauth starts the NabuAuth single sign-on server.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"

	"nabuauth/internal/config"
	"nabuauth/internal/crmintake"
	"nabuauth/internal/mcp"
	"nabuauth/internal/server"
	"nabuauth/internal/store"
	"nabuauth/internal/tokens"
)

func main() {
	configPath := flag.String("config", envOr("NABUAUTH_CONFIG", "apps.yaml"), "path to the YAML config file")
	// Password reset stays operator-side even where outbound mail is configured:
	// a mailed code signs somebody in, but a reset link is a different flow, and
	// one this form still does not have. An operator with shell access recovers
	// an account instead — which is the same trust boundary, since that operator
	// can already read the database.
	resetEmail := flag.String("reset-password", "", "set a new password for this account, print it, and exit")
	createEmail := flag.String("create-user", "", "create an account with a generated password, print it, and exit")
	createName := flag.String("name", "", "display name for -create-user")
	createAdmin := flag.Bool("admin", false, "make the account created by -create-user an administrator")
	// NabuCRM hears about every account made from now on. These two cover the
	// accounts made before that, and reports NabuCRM refused.
	crmBackfill := flag.Bool("crm-backfill", false, "queue a NabuCRM signup report for every existing account, print how many, and exit")
	crmRequeue := flag.Bool("crm-requeue-failed", false, "put the reports NabuCRM refused back in the queue, print how many, and exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Error("failed to load config", "path", *configPath, "error", err)
		os.Exit(1)
	}

	dsn := databaseURL()
	if dsn == "" {
		log.Error("no database configured: set DATABASE_URL, or DB_HOST/DB_DATABASE/DB_USERNAME/DB_PASSWORD")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, dsn)
	if err != nil {
		log.Error("database unavailable", "error", err)
		os.Exit(1)
	}
	defer st.Close()

	// Every account created from here on — by the sign-in form, a provider,
	// a phone code, the admin page or -create-user — is reported to NabuCRM's
	// intake door, queued in the transaction that creates it.
	crmIntake := envBool("CRM_INTAKE_ENABLED", true)
	st.ReportSignups(crmIntake, func(err error) {
		log.Warn("could not queue the NabuCRM signup report; the account was created anyway", "error", err)
	})

	if *createEmail != "" {
		if err := createUser(ctx, st, *createEmail, *createName, *createAdmin); err != nil {
			log.Error("could not create the account", "email", *createEmail, "error", err)
			os.Exit(1)
		}
		return
	}

	if *resetEmail != "" {
		if err := resetPassword(ctx, st, *resetEmail); err != nil {
			log.Error("could not reset the password", "email", *resetEmail, "error", err)
			os.Exit(1)
		}
		return
	}

	if *crmBackfill {
		queued, total, err := st.QueueSignupBackfill(ctx)
		if err != nil {
			log.Error("could not queue the NabuCRM backfill", "error", err)
			os.Exit(1)
		}
		fmt.Printf("Queued %d new signup report(s) for %d account(s); the rest were already queued or sent.\n", queued, total)
		fmt.Println("The running server sends them; with NABUGATE_SECRET unset they wait until it is set.")
		return
	}

	if *crmRequeue {
		n, err := st.RequeueFailedCRMEvents(ctx)
		if err != nil {
			log.Error("could not requeue refused NabuCRM reports", "error", err)
			os.Exit(1)
		}
		fmt.Printf("Put %d refused report(s) back in the queue.\n", n)
		return
	}

	keys, err := loadKeyring(ctx, st)
	if err != nil {
		log.Error("could not load signing keys", "error", err)
		os.Exit(1)
	}

	srv, err := server.New(cfg, st, keys, log)
	if err != nil {
		log.Error("could not start server", "error", err)
		os.Exit(1)
	}

	// The MCP endpoint: a read-only view of accounts, apps and wallets for an
	// AI client, on its own path behind its own token.
	//
	// Disabled without a token, and said so out loud — a 404 on /mcp with
	// nothing in the log is a support conversation. Refusing to boot is
	// deliberately not the behaviour: an absent MCP token must not take
	// sign-in for the whole estate down.
	mcpToken := ""
	if cfg.MCP.Enabled {
		tokenEnv := cfg.MCP.TokenEnv
		if tokenEnv == "" {
			tokenEnv = "NABUAUTH_MCP_TOKEN"
		}

		// Read here rather than through the ${VAR} expansion apps.yaml uses, so
		// all four services take their MCP token by one mechanism.
		mcpToken = os.Getenv(tokenEnv)
		if mcpToken == "" {
			log.Warn("mcp disabled: its token variable is unset", "var", tokenEnv)
		}
	}

	mcpServer := mcp.New("nabuauth", mcp.Version, cfg.MCP.Path, mcpToken, log)
	mcp.Register(mcpServer, cfg, st)
	srv = srv.WithMCP(mcpServer)

	if err := srv.SyncApps(ctx); err != nil {
		log.Error("could not register ecosystem apps", "error", err)
		os.Exit(1)
	}

	appIDs := make([]string, 0, len(cfg.Apps))
	for _, a := range cfg.Apps {
		appIDs = append(appIDs, a.ID)
	}
	// A half-configured gateway is the quiet failure: the phone field simply
	// does not appear, and nothing distinguishes "this deployment has no SMS" —
	// which is a fine thing to be — from "the key was left out of the compose
	// file", which is not.
	if cfg.Sms.BaseURL != "" && !cfg.Sms.Configured() {
		log.Warn("an SMS gateway URL is configured but its key variable is empty; phone sign-in will not be offered",
			"key_env", cfg.Sms.KeyEnv)
	}
	// Same for mail: a host with no sender address the relay would accept.
	if cfg.Mail.Host != "" && !cfg.Mail.Configured() {
		log.Warn("an SMTP host is configured but there is no address to send from; email sign-in codes will not be offered")
	}

	log.Info("nabuauth starting",
		"port", cfg.Server.Port,
		"issuer", cfg.Server.Issuer,
		"signing_key", keys.SigningKID(),
		"apps", appIDs,
		"registration_open", cfg.Server.AllowRegistration,
		"phone_sign_in", cfg.Sms.Configured(),
		"email_sign_in", cfg.Mail.Configured(),
		"mcp", mcpServer.Enabled(),
		"crm_intake", crmIntake && os.Getenv("NABUGATE_SECRET") != "",
	)

	// Expired codes, tokens and sessions accumulate forever otherwise; the sweep
	// is cheap and keeps the tables from becoming the biggest thing in the
	// database.
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.Cleanup(context.Background()); err != nil {
					log.Warn("cleanup", "error", err)
				}
			}
		}
	}()

	// Deliver the queued reports. Without NABUGATE_SECRET they wait and the
	// sender says so once, rather than failing a sign-in or every tick.
	if crmIntake {
		sender := &crmintake.Sender{
			Outbox: st,
			URL:    envOr("CRM_INTAKE_URL", crmintake.DefaultURL),
			Secret: os.Getenv("NABUGATE_SECRET"),
			Client: &http.Client{Timeout: 15 * time.Second},
			Log:    log,
		}
		go sender.Run(ctx, 30*time.Second)
	}

	if envBool("NABUAUTH_TELEGRAM_BOT_CODES", false) {
		srv.StartTelegramBotCodes(ctx)
	}

	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Server.Port),
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("server stopped", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Warn("shutdown", "error", err)
	}
}

// createUser adds an account and prints its generated password once.
//
// Sign-up is closed in production, and the apps present a Nabu account as the
// only way in, so without this there is no path to a second person: an
// administrator would have to write to the database by hand.
func createUser(ctx context.Context, st *store.Store, email, name string, admin bool) error {
	if name == "" {
		name = email
		if at := strings.IndexByte(email, '@'); at > 0 {
			name = email[:at]
		}
	}

	password, err := generatePassword()
	if err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	user, err := st.CreateUser(ctx, name, email, "", string(hash), admin, true)
	if errors.Is(err, store.ErrDuplicate) {
		return fmt.Errorf("an account with that email or phone already exists")
	}
	if err != nil {
		return err
	}

	role := "user"
	if user.IsAdmin {
		role = "administrator"
	}
	fmt.Printf("Created %s (%s) with password: %s\n", user.Email, role, password)
	fmt.Println("Give it to them over a channel you trust, and have them change it after signing in.")
	return nil
}

// generatePassword returns a random password strong enough that printing it
// once and never storing it is safe.
func generatePassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// resetPassword sets a fresh random password on an account and prints it once.
//
// A generated password is printed rather than read from a flag on purpose: a
// password typed on the command line ends up in the shell history and in the
// process list, where anyone on the box can read it.
func resetPassword(ctx context.Context, st *store.Store, email string) error {
	user, err := st.UserByEmail(ctx, email)
	if err != nil {
		return fmt.Errorf("no account with that email: %w", err)
	}

	password, err := generatePassword()
	if err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := st.SetPassword(ctx, user.ID, string(hash)); err != nil {
		return err
	}
	// Every existing session and refresh token is killed: a password reset is
	// also the lever for "someone else is in my account", and leaving their
	// session alive would defeat it.
	if err := st.RevokeUserSessions(ctx, user.ID); err != nil {
		return err
	}
	if err := st.RevokeUserTokens(ctx, user.ID); err != nil {
		return err
	}

	fmt.Printf("Password for %s reset to: %s\n", user.Email, password)
	fmt.Println("Every existing session and refresh token for this account has been revoked.")
	fmt.Println("Sign in and change it from the account page.")
	return nil
}

// loadKeyring reads the signing keys, generating one on first boot so a fresh
// deployment issues valid tokens with no manual key ceremony.
func loadKeyring(ctx context.Context, st *store.Store) (*tokens.Keyring, error) {
	stored, err := st.ActiveSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(stored) == 0 {
		kid, pem, err := tokens.GenerateKey()
		if err != nil {
			return nil, err
		}
		if err := st.InsertSigningKey(ctx, store.SigningKey{KID: kid, PrivatePEM: pem}); err != nil {
			return nil, err
		}
		// Re-read rather than trusting the local copy: two replicas booting at
		// once both insert, and only one row wins.
		if stored, err = st.ActiveSigningKeys(ctx); err != nil {
			return nil, err
		}
	}
	keys := make([]struct{ KID, PEM string }, 0, len(stored))
	for _, k := range stored {
		keys = append(keys, struct{ KID, PEM string }{k.KID, k.PrivatePEM})
	}
	return tokens.NewKeyring(keys)
}

// databaseURL builds the connection string, accepting either a single
// DATABASE_URL or the discrete DB_* variables the compose file already sets.
func databaseURL() string {
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		return dsn
	}
	host := envOr("DB_HOST", "")
	if host == "" {
		return ""
	}
	return fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=%s",
		os.Getenv("DB_USERNAME"),
		os.Getenv("DB_PASSWORD"),
		host,
		envOr("DB_PORT", "5432"),
		envOr("DB_DATABASE", "nabuauth"),
		envOr("DB_SSLMODE", "disable"),
	)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envBool reads an on/off switch, keeping the fallback for anything else.
func envBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return fallback
}
