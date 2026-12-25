package db

import "testing"

func TestSessionEpochBumpIsMonotonic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key='sec_session_epoch'`) })

	first := d.SessionEpoch()
	next, err := d.BumpSessionEpoch()
	if err != nil {
		t.Fatal(err)
	}
	if next != first+1 || d.SessionEpoch() != next {
		t.Fatalf("epoch bump = %d -> %d, read back %d", first, next, d.SessionEpoch())
	}
}
