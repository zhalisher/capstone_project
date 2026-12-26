// Command server runs the VaultBackup server.
//
//	server                     start the web server (default)
//	server migrate             apply database migrations and exit
//	server create-admin -email E -name N   create an administrator; the
//	                           password is read from VB_ADMIN_PASSWORD
//
// Settings come from environment variables, see .env.example.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vaultbackup/internal/app"
	"vaultbackup/internal/auth"
	"vaultbackup/internal/config"
	"vaultbackup/internal/db"
	"vaultbackup/internal/model"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log, os.Args[1:]); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := "serve"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "serve":
		return serve(ctx, cfg, log)
	case "migrate":
		conn, err := db.Open(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := db.Migrate(ctx, conn); err != nil {
			return err
		}
		fmt.Println("migrations applied")
		return nil
	case "create-admin":
		return createAdmin(ctx, cfg, args)
	}
	return fmt.Errorf("unknown command %q (use serve, migrate or create-admin)", cmd)
}

func serve(ctx context.Context, cfg config.Config, log *slog.Logger) error {
	a, err := app.New(ctx, cfg, nil, log)
	if err != nil {
		return err
	}
	defer a.DB.Close()
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           a.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Addr, "detector", cfg.Detector)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
	return nil
}

// createAdmin is the only way to create an administrator. The password comes
// from an environment variable, so it never appears in the shell history.
func createAdmin(ctx context.Context, cfg config.Config, args []string) error {
	fs := flag.NewFlagSet("create-admin", flag.ContinueOnError)
	email := fs.String("email", "", "administrator email")
	name := fs.String("name", "Administrator", "full name")
	office := fs.String("office", "", "office name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	password := os.Getenv("VB_ADMIN_PASSWORD")
	if *email == "" || password == "" {
		return errors.New("usage: VB_ADMIN_PASSWORD=... server create-admin -email admin@office.kz [-name N] [-office O]")
	}
	conn, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := db.Migrate(ctx, conn); err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	store := &db.Store{DB: conn}
	acct, err := store.CreateAccount(ctx, *email, *name, hash, model.RoleAdmin, "")
	if err != nil {
		return err
	}
	if *office != "" {
		if _, err := conn.ExecContext(ctx, `UPDATE accounts SET office_name = $2 WHERE account_id = $1`, acct.ID, *office); err != nil {
			return err
		}
	}
	fmt.Println("administrator created:", acct.Email)
	return nil
}
