package nodes

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
)

var rateLimitTierRe = regexp.MustCompile(`^[a-z0-9:._-]{1,64}$`)

// NormalizeDisplayName trims a display name and checks it is 1 to 128
// characters.
func NormalizeDisplayName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.FieldError("display_name", "Display name is required.")
	}
	if utf8.RuneCountInString(name) > MaxDisplayNameLen {
		return "", errors.FieldError("display_name", "Display name must be at most 128 characters.")
	}
	return name, nil
}

func checkSlug(snap *feed.Snapshot, slug string) error {
	if !ValidSlug(slug) {
		return errors.FieldError("slug", "Use 3 to 63 lowercase letters, digits and hyphens, starting with a letter.")
	}
	if snap.ReservedSlugs[slug] {
		return errors.FieldError("slug", "That name is reserved.")
	}
	return nil
}

func slugTaken(slug string) error {
	return errors.ConflictError("That name is taken.", "slug", slug)
}

// KindNotHere is the 422 for a child kind whose parent isn't the node's kind,
// on a create or a list.
func KindNotHere(kind string) error {
	return errors.FieldError("kind", fmt.Sprintf("Kind %s can't go here.", kind))
}

func parentNotLive(parent *Node) error {
	return errors.ParentDeletedError(parent.Kind, parent.ID)
}
