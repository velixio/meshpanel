package db

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func openTest(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestMigrationsIdempotent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = Open(p)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer d.Close()
	var n int
	if err := d.SQL.QueryRow(`SELECT count(*) FROM schema_migrations`).Scan(&n); err != nil || n != len(migrationFiles()) {
		t.Fatalf("migrations recorded = %d (%v)", n, err)
	}
}

func TestLastOwnerGuard(t *testing.T) {
	d := openTest(t)
	ctx := context.Background()
	a, err := d.CreateAccount(ctx, Account{Username: "boss", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetRole(ctx, a.ID, "admin"); err != ErrLastOwner {
		t.Fatalf("demote last owner: %v", err)
	}
	if err := d.DeleteAccount(ctx, a.ID); err != ErrLastOwner {
		t.Fatalf("delete last owner: %v", err)
	}
	b, _ := d.CreateAccount(ctx, Account{Username: "boss2", Role: "owner"})
	if err := d.SetRole(ctx, a.ID, "admin"); err != nil {
		t.Fatalf("demote with second owner: %v", err)
	}
	if err := d.DeleteAccount(ctx, b.ID); err != ErrLastOwner {
		t.Fatalf("delete new last owner: %v", err)
	}
}

func TestUsernameUnique(t *testing.T) {
	d := openTest(t)
	ctx := context.Background()
	if _, err := d.CreateAccount(ctx, Account{Username: "Ravi", Role: "member"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateAccount(ctx, Account{Username: "ravi", Role: "member"}); err == nil {
		t.Fatal("case-insensitive duplicate accepted")
	}
}

// fileMode returns the permission bits of the file at path.
func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// TestNewDatabaseIsPrivate verifies a database created by Open is readable by
// the service user only: it holds password hashes, sealed 2FA secrets and
// session hashes.
func TestNewDatabaseIsPrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "t.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := fileMode(t, p); got != 0o600 {
		t.Fatalf("new database mode = %o, want 600", got)
	}
}

// TestOpenLeavesExistingDatabaseModeAlone verifies Open never changes the
// permissions of a database that is already there.
func TestOpenLeavesExistingDatabaseModeAlone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.db")
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	d, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := fileMode(t, p); got != 0o640 {
		t.Fatalf("existing database mode changed to %o", got)
	}
}

// TestBackupIsPrivate verifies a backup, which is a full copy of the database,
// is written readable by its owner only and still holds the data.
func TestBackupIsPrivate(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	d := openTest(t)
	ctx := context.Background()
	if _, err := d.CreateAccount(ctx, Account{Username: "boss", Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := d.Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	if got := fileMode(t, dest); got != 0o600 {
		t.Fatalf("backup mode = %o, want 600", got)
	}
	copy, err := OpenExisting(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.Close()
	if _, err := copy.GetAccountByUsername(ctx, "boss"); err != nil {
		t.Fatalf("backup does not hold the account: %v", err)
	}
}

// TestBackupRefusesExistingFile verifies a backup never writes into a file
// that already exists, so it cannot follow a planted link or overwrite data.
func TestBackupRefusesExistingFile(t *testing.T) {
	d := openTest(t)
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(dest, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := d.Backup(context.Background(), dest); err == nil {
		t.Fatal("backup wrote into an existing file")
	}
	if got := fileMode(t, dest); got != 0o644 {
		t.Fatalf("existing file mode changed to %o", got)
	}
}
