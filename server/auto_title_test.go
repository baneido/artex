package server

import "testing"

func TestAutoTitleMayReplace(t *testing.T) {
	for _, current := range []string{"", "New conversation", "新对话", "first message preview"} {
		if !autoTitleMayReplace(current, "first message preview") {
			t.Fatalf("expected %q to be replaceable", current)
		}
	}
	if autoTitleMayReplace("title edited by the user", "first message preview") {
		t.Fatal("manual title must not be overwritten")
	}
}

func TestAutoTitleIsUsable(t *testing.T) {
	for _, generated := range []string{"", "New conversation", "新对话"} {
		if autoTitleIsUsable(generated) {
			t.Fatalf("placeholder title %q must be rejected", generated)
		}
	}
	if !autoTitleIsUsable("Tidy up project settings") {
		t.Fatal("generated title should be accepted")
	}
}
