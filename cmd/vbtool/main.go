// Command vbtool is the VaultBackup command line tool.
//
// It backs up a folder (so Windows Task Scheduler or cron can run backups
// every evening), lists and restores versions, and builds test data for the
// ransomware detector.
//
//	vbtool backup  -repo ID FOLDER
//	vbtool repos   [list | create NAME]
//	vbtool history -repo ID
//	vbtool show    -snapshot ID
//	vbtool restore -file ID -out PATH
//	vbtool scenario normal  -src FOLDER -out FOLDER [-steps N] [-seed S]
//	vbtool scenario encrypt -dir FOLDER [-share 1.0] [-mode full|partial] [-rename .locked]
//	vbtool dataset -src FOLDER -out features.csv [-runs 30] [-steps 8]
//
// The server address and token come from -server and -token, or from the
// VB_SERVER and VB_TOKEN environment variables.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"vaultbackup/internal/apitypes"
	"vaultbackup/internal/client"
	"vaultbackup/internal/scenarios"
)

const version = "1.0.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vbtool:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New(`usage:
  vbtool backup  -repo ID FOLDER
  vbtool repos   [list | create NAME]
  vbtool history -repo ID
  vbtool show    -snapshot ID
  vbtool restore -file ID -out PATH
  vbtool scenario normal  -src FOLDER -out FOLDER [-steps N] [-seed S]
  vbtool scenario encrypt -dir FOLDER [-share 1.0] [-mode full|partial] [-rename .locked]
  vbtool dataset -src FOLDER -out features.csv [-runs 30] [-steps 8]
  vbtool version
server and token: -server URL -token TOKEN, or VB_SERVER and VB_TOKEN`)
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "backup":
		return cmdBackup(ctx, args[1:])
	case "repos":
		return cmdRepos(ctx, args[1:])
	case "history":
		return cmdHistory(ctx, args[1:])
	case "show":
		return cmdShow(ctx, args[1:])
	case "restore":
		return cmdRestore(ctx, args[1:])
	case "scenario":
		return cmdScenario(args[1:])
	case "dataset":
		return cmdDataset(ctx, args[1:])
	case "version", "-v", "--version":
		fmt.Println("vbtool", version)
		return nil
	}
	return usage()
}

// connection flags shared by the commands that talk to the server
func connFlags(fs *flag.FlagSet) (*string, *string) {
	server := fs.String("server", envOr("VB_SERVER", "http://localhost:8080"), "server address")
	token := fs.String("token", os.Getenv("VB_TOKEN"), "personal API token")
	return server, token
}

func newClient(server, token string) (*client.Client, error) {
	if token == "" {
		return nil, errors.New("no API token: create one on the Tokens page and pass -token or set VB_TOKEN")
	}
	return client.New(server, token), nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func cmdBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	server, token := connFlags(fs)
	repo := fs.String("repo", os.Getenv("VB_REPO"), "repository ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" || fs.NArg() != 1 {
		return errors.New("usage: vbtool backup -repo ID FOLDER")
	}
	c, err := newClient(*server, *token)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := c.Backup(ctx, *repo, fs.Arg(0))
	if err != nil {
		return err
	}
	s := res.Snapshot
	fmt.Printf("version %d %s in %s\n", s.Number, s.Status, time.Since(start).Round(time.Millisecond))
	fmt.Printf("files %d, size %s, new data %s, reused chunks %d of %d, saved %.1f%%\n",
		s.Files, human(s.LogicalBytes), human(s.PhysicalBytes), res.ReusedChunks, res.ReusedChunks+res.NewChunks, res.SavingPercent)
	printRisk(s.Risk)
	if s.Risk != nil && s.Risk.Label == "SUSPICIOUS" {
		os.Exit(3) // lets a scheduled task notice the warning
	}
	return nil
}

func printRisk(r *apitypes.Risk) {
	if r == nil {
		return
	}
	fmt.Printf("risk: %s (score %.2f)", r.Label, r.Score)
	if r.Note != "" {
		fmt.Printf(", %s", r.Note)
	}
	fmt.Println()
	for _, x := range r.Reasons {
		fmt.Println("  -", x.Text)
	}
	if r.LastCleanNumber > 0 {
		fmt.Printf("  last clean version: %d (%s)\n", r.LastCleanNumber, r.LastCleanSnapshotID)
	}
}

func cmdRepos(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("repos", flag.ContinueOnError)
	server, token := connFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := newClient(*server, *token)
	if err != nil {
		return err
	}
	if fs.NArg() >= 2 && fs.Arg(0) == "create" {
		r, err := c.CreateRepo(ctx, strings.Join(fs.Args()[1:], " "))
		if err != nil {
			return err
		}
		fmt.Println(r.ID)
		return nil
	}
	repos, err := c.ListRepos(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tVERSIONS\tSIZE\tSTORED\tSAVED")
	for _, r := range repos {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%.1f%%\n", r.ID, r.Name, r.Snapshots, human(r.LogicalBytes), human(r.PhysicalBytes), r.SavingPercent)
	}
	return tw.Flush()
}

func cmdHistory(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	server, token := connFlags(fs)
	repo := fs.String("repo", os.Getenv("VB_REPO"), "repository ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := newClient(*server, *token)
	if err != nil {
		return err
	}
	list, err := c.History(ctx, *repo)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tID\tSTATUS\tRISK\tFILES\tSIZE\tRECEIVED")
	for _, s := range list {
		risk := "-"
		if s.Risk != nil {
			risk = s.Risk.Label
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%s\t%s\n", s.Number, s.ID, s.Status, risk, s.Files, human(s.LogicalBytes), s.ReceivedAt.Local().Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

func cmdShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	server, token := connFlags(fs)
	id := fs.String("snapshot", "", "snapshot ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := newClient(*server, *token)
	if err != nil {
		return err
	}
	s, err := c.Snapshot(ctx, *id)
	if err != nil {
		return err
	}
	fmt.Printf("version %d, %s, %d files\n", s.Number, s.Status, s.Files)
	printRisk(s.Risk)
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FILE ID\tSIZE\tPATH")
	for _, f := range s.FileList {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", f.ID, human(f.Size), f.Path)
	}
	return tw.Flush()
}

func cmdRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	server, token := connFlags(fs)
	id := fs.String("file", "", "file ID")
	out := fs.String("out", "", "where to write the restored file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || *out == "" {
		return errors.New("usage: vbtool restore -file ID -out PATH")
	}
	c, err := newClient(*server, *token)
	if err != nil {
		return err
	}
	tmp := *out + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if err := c.Download(ctx, *id, f); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, *out); err != nil {
		return err
	}
	fmt.Println("restored to", *out)
	return nil
}

func cmdScenario(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "normal":
		fs := flag.NewFlagSet("scenario normal", flag.ContinueOnError)
		src := fs.String("src", "", "folder with sample files")
		out := fs.String("out", "", "new folder for the versions")
		steps := fs.Int("steps", 5, "number of working days to simulate")
		seed := fs.Int64("seed", 1, "random seed")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *src == "" || *out == "" {
			return errors.New("usage: vbtool scenario normal -src FOLDER -out FOLDER")
		}
		rnd := rand.New(rand.NewSource(*seed))
		prev := filepath.Join(*out, "v0")
		if err := scenarios.CopyTree(*src, prev); err != nil {
			return err
		}
		for i := 1; i <= *steps; i++ {
			next := filepath.Join(*out, fmt.Sprintf("v%d", i))
			if err := scenarios.CopyTree(prev, next); err != nil {
				return err
			}
			if err := scenarios.NormalEdit(next, rnd); err != nil {
				return err
			}
			prev = next
		}
		fmt.Printf("wrote v0 to v%d in %s\n", *steps, *out)
		return nil
	case "encrypt":
		fs := flag.NewFlagSet("scenario encrypt", flag.ContinueOnError)
		dir := fs.String("dir", "", "scenario folder to encrypt (made by vbtool scenario normal)")
		share := fs.Float64("share", 1.0, "share of files to encrypt")
		mode := fs.String("mode", "full", "full or partial")
		rename := fs.String("rename", "", "extension to add, for example .locked")
		seed := fs.Int64("seed", 1, "random seed")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		n, err := scenarios.Encrypt(*dir, scenarios.Attack{Share: *share, Mode: scenarios.Mode(*mode), Rename: *rename}, rand.New(rand.NewSource(*seed)))
		if err != nil {
			return err
		}
		fmt.Printf("encrypted %d files in %s\n", n, *dir)
		return nil
	}
	return usage()
}

func cmdDataset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dataset", flag.ContinueOnError)
	src := fs.String("src", "", "folder with sample files, for example a NapierOne subset")
	out := fs.String("out", "features.csv", "CSV file to write")
	runs := fs.Int("runs", 30, "independent histories")
	steps := fs.Int("steps", 8, "normal working days per history")
	chunk := fs.Int("chunk", 1<<20, "chunk size in bytes")
	seed := fs.Int64("seed", 1, "random seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *src == "" {
		return errors.New("usage: vbtool dataset -src FOLDER -out features.csv")
	}
	rows, err := scenarios.BuildDataset(ctx, *src, *runs, *steps, *chunk, *seed)
	if err != nil {
		return err
	}
	f, err := os.Create(*out)
	if err != nil {
		return err
	}
	if err := scenarios.WriteCSV(f, rows); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("wrote %d rows to %s\n", len(rows), *out)
	return nil
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
