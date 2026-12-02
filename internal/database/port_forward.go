package database

// PortForward owns an entry socket. Landing nodes may be shared by any number
// of entries. Configuration is immutable until the two agents finish cleanup.
type PortForward struct {
	ID             string `gorm:"primaryKey;size:32" json:"id"`
	EntryUUID      string `gorm:"uniqueIndex:forward_socket;not null" json:"entry_uuid"`
	EntryPort      int    `gorm:"uniqueIndex:forward_socket;not null" json:"entry_port"`
	PeerUUID       string `gorm:"index;not null" json:"peer_uuid"`
	Mode           string `json:"mode"`
	Protocol       string `json:"protocol"`
	Revision       uint64 `gorm:"not null;default:1" json:"revision"`
	Slot           *int   `gorm:"uniqueIndex" json:"-"`
	EntryInstallID string `json:"-"`
	PeerInstallID  string `json:"-"`
	EntryIdentity  string `json:"-"`
	PeerIdentity   string `json:"-"`
	Removing       bool   `json:"removing"`
	EntryRemoved   bool   `json:"-"`
	PeerRemoved    bool   `json:"-"`
}
