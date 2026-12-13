package resources

import "testing"

// A held pack assignment change names what waits: an agent's governance profile, or a compliance pack.
func TestPackChangeLabel(t *testing.T) {
	for pack, want := range map[string]string{"safe-default": "Profile", "coding-agent": "Profile", "hipaa": "Compliance pack", " soc2 ": "Compliance pack"} {
		if got := packChangeLabel(pack); got != want {
			t.Fatalf("packChangeLabel(%q) = %q, want %q", pack, got, want)
		}
	}
}
