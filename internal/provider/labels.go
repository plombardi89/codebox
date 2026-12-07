package provider

// The labels that mark a cloud resource as created by codebox for a box. Each
// provider applies them in its own form -- Hetzner as labels, Azure as tags
// -- under these same keys.
const (
	// LabelManaged is "true" on every resource codebox creates.
	LabelManaged = "codebox-managed"

	// LabelBox is the name of the box the resource was created for.
	LabelBox = "codebox-box"

	// LabelKey is the key ID (see KeyID) of that box's key pair, which tells
	// it apart from a box of the same name on another machine.
	LabelKey = "codebox-key"
)

// OwnerLabels returns the labels that mark a resource as created by codebox
// for the box called name, whose key pair has the ID keyID.
//
// They hold nothing that a provider's label rules could refuse: box names are
// short DNS labels and key IDs short hex strings. Anything a provider records
// beyond them, such as a source range, which Hetzner label values cannot
// hold, is its own business.
func OwnerLabels(name, keyID string) map[string]string {
	return map[string]string{LabelManaged: "true", LabelBox: name, LabelKey: keyID}
}

// OwnedBy reports whether labels mark a resource as created by codebox for
// the box called name, whose key pair has the ID keyID. Without a key ID
// nothing can be shown to be the box's.
func OwnedBy(labels map[string]string, name, keyID string) bool {
	return keyID != "" &&
		labels[LabelManaged] == "true" && labels[LabelBox] == name && labels[LabelKey] == keyID
}
