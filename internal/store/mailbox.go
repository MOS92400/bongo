package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cockroachdb/pebble"
	"google.golang.org/protobuf/proto"

	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// RaftApplier applies commands through Raft consensus.
type RaftApplier interface {
	ApplyCommand(cmd *bongov1.RaftCommand, timeout time.Duration) error
}

// MailboxStore provides IMAP mailbox operations on top of PebbleStore + Raft.
type MailboxStore struct {
	store    *PebbleStore
	applier  RaftApplier
	notifier MailboxNotifier
}

// NewMailboxStore creates a new MailboxStore.
func NewMailboxStore(store *PebbleStore, applier RaftApplier) *MailboxStore {
	return &MailboxStore{store: store, applier: applier}
}

// DefaultMailboxes is the set of standard IMAP mailboxes.
var DefaultMailboxes = []string{"INBOX", "Sent", "Drafts", "Trash", "Junk"}

const (
	mailboxAppendPrefix  = "/__mailbox_append__/"
	mailboxCopyPrefix    = "/__mailbox_copy__/"
	mailboxDeletePrefix  = "/__mailbox_delete__/"
	mailboxDeliverPrefix = "/__mailbox_deliver__/"
	mailboxExpungePrefix = "/__mailbox_expunge__/"
	// mailboxExpungeUIDsPrefix is a separate key from the flag-based expunge so
	// a node on an earlier binary stores it as a literal key instead of
	// expunging every \Deleted message.
	mailboxExpungeUIDsPrefix = "/__mailbox_expunge_uids__/"
	mailboxMovePrefix        = "/__mailbox_move__/"
	mailboxRenamePrefix      = "/__mailbox_rename__/"

	mailboxSubscribePrefix = "/__mailbox_subscribe__/"

	// mailboxTransferXPrefix copies or moves messages between mailboxes of two
	// different owners in one batch (mailbox_transfer.go).
	mailboxTransferXPrefix = "/__mailbox_xfer__/"

	// mailboxAssignIDPrefix gives a mailbox its stable id and writes the
	// lookup key in one batch.
	mailboxAssignIDPrefix = "/__mailbox_assignid__/"
)

// mailboxIDLen is the length of a mailbox id: 16 random bytes, hex encoded.
const mailboxIDLen = 32

// ValidMailboxID reports whether s is exactly 32 lowercase hex characters.
// Ids reach Pebble key segments and later come from untrusted input, so
// nothing else may be used to build a key. Address book ids and grant
// resource ids share the format.
func ValidMailboxID(s string) bool {
	if len(s) != mailboxIDLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// mailboxAssignIDPayload carries the id. The caller generates it: the FSM
// must never read randomness or the clock, or replicas would diverge.
type mailboxAssignIDPayload struct {
	ID string `json:"id"`
}

type mailboxTransferPayload struct {
	SrcMailbox string `json:"src_mailbox"`
	SrcUID     uint32 `json:"src_uid"`
	DstMailbox string `json:"dst_mailbox"`
}

type mailboxRenamePayload struct {
	OldName string `json:"old_name"`
	NewName string `json:"new_name"`
}

type mailboxDeliveryPayload struct {
	Meta  []byte `json:"meta"`
	Flags uint32 `json:"flags"`
}

// mailboxExpungePayload is the body of an expunge-by-uid command. (The
// flag-based expunge has no body and removes every message flagged \Deleted.)
// It removes exactly the listed UIDs, whatever their flags, so a message the user flagged
// \Deleted and left in place stays unless it is listed.
type mailboxExpungePayload struct {
	UIDs []uint32 `json:"uids"`
}

// mailboxSubscribePayload carries the state the client asked for, in the
// positive sense the IMAP commands use. The inversion to MailboxMeta's
// unsubscribed field happens at apply time, so the wire payload of a
// SUBSCRIBE reads as "subscribed": true.
type mailboxSubscribePayload struct {
	Subscribed bool `json:"subscribed"`
}

// MailboxCommandResult reports what a synthetic mailbox command changed. It is
// produced inside the apply, which runs on EVERY node, so anything derived from
// it -- derived indexes, notifications -- happens cluster-wide rather than only
// on the node whose client issued the command.
type MailboxCommandResult struct {
	// NewMail describes a delivery or an append. It is distinct from Arrivals
	// because it carries the GUID and MailMeta the caller needs for derived
	// indexing, not just the mailbox position a watcher needs.
	NewMail *MailboxNewMail

	// Arrivals lists messages that appeared in a mailbox without a new MailMeta
	// being written: the destination half of a move or a copy. Nothing else
	// announces those, so a client watching the destination would otherwise see
	// a mailbox that silently gained a message.
	Arrivals []MailboxMessageRef

	// Expunged lists messages that are no longer in their mailbox: the ones an
	// EXPUNGE removed, and the source half of a move.
	Expunged []MailboxMessageRef

	// NewMails lists MailMeta records a cross-owner transfer wrote. They exist
	// only so every node can feed the derived indexes and the blob syncer, as
	// for a delivery. They are not announced: Arrivals already carry the
	// notification, and announcing both would send a client two EXISTS for one
	// message.
	NewMails []*MailboxNewMail
}

// MailboxMessageRef names one message by its position in a mailbox. It carries
// no sequence number for the reason set out on MailboxNotifier.NotifyExpunge:
// a sequence number belongs to a session's view, not to the message.
type MailboxMessageRef struct {
	UserID  string
	Mailbox string
	UID     uint32
}

type MailboxNewMail struct {
	UserID  string
	Mailbox string
	UID     uint32
	GUID    string
	Meta    *bongov1.MailMeta
}

func mailboxMetaKey(userID, name string) []byte {
	return []byte(fmt.Sprintf("/user/%s/mailbox/%s/meta", userID, name))
}

func mailboxMsgPrefix(userID, name string) []byte {
	return []byte(fmt.Sprintf("/user/%s/mailbox/%s/msg/", userID, name))
}

func mailboxMsgKey(userID, name string, uid uint32) []byte {
	return []byte(fmt.Sprintf("/user/%s/mailbox/%s/msg/%010d", userID, name, uid))
}

func mailboxPrefix(userID string) []byte {
	return []byte(fmt.Sprintf("/user/%s/mailbox/", userID))
}

func mailboxAppendKey(userID, mailbox string) []byte {
	return []byte(mailboxAppendPrefix + userID + "/" + mailbox)
}

func mailboxCopyKey(userID string) []byte {
	return []byte(mailboxCopyPrefix + userID)
}

func mailboxDeleteKey(userID, mailbox string) []byte {
	return []byte(mailboxDeletePrefix + userID + "/" + mailbox)
}

func mailboxDeliverKey(userID, mailbox string) []byte {
	return []byte(mailboxDeliverPrefix + userID + "/" + mailbox)
}

func mailboxExpungeKey(userID, mailbox string) []byte {
	return []byte(mailboxExpungePrefix + userID + "/" + mailbox)
}

func mailboxExpungeUIDsKey(userID, mailbox string) []byte {
	return []byte(mailboxExpungeUIDsPrefix + userID + "/" + mailbox)
}

func mailboxMoveKey(userID string) []byte {
	return []byte(mailboxMovePrefix + userID)
}

func mailboxRenameKey(userID string) []byte {
	return []byte(mailboxRenamePrefix + userID)
}

// mailboxIDKey is the lookup key from a mailbox id to its name. Its value is
// the raw mailbox name, not a protobuf. The id is validated hex, so it needs
// no escaping. It sits outside mailboxPrefix, so mailbox listings never see it.
func mailboxIDKey(userID, id string) []byte {
	return []byte("/user/" + userID + "/mailboxid/" + id)
}

func mailboxAssignIDKey(userID, mailbox string) []byte {
	return []byte(mailboxAssignIDPrefix + userID + "/" + mailbox)
}

func mailboxSubscribeKey(userID, mailbox string) []byte {
	return []byte(mailboxSubscribePrefix + userID + "/" + mailbox)
}

// IsMailboxAppendCommand reports whether the key represents a synthetic
// single-command mailbox append operation.
func IsMailboxAppendCommand(key []byte) bool {
	return strings.HasPrefix(string(key), mailboxAppendPrefix)
}

// IsMailboxSyntheticCommand reports whether the key represents a synthetic
// mailbox operation handled directly by the FSM.
func IsMailboxSyntheticCommand(key []byte) bool {
	keyStr := string(key)
	return strings.HasPrefix(keyStr, mailboxAppendPrefix) ||
		strings.HasPrefix(keyStr, mailboxCopyPrefix) ||
		strings.HasPrefix(keyStr, mailboxDeletePrefix) ||
		strings.HasPrefix(keyStr, mailboxDeliverPrefix) ||
		strings.HasPrefix(keyStr, mailboxExpungePrefix) ||
		strings.HasPrefix(keyStr, mailboxExpungeUIDsPrefix) ||
		strings.HasPrefix(keyStr, mailboxMovePrefix) ||
		strings.HasPrefix(keyStr, mailboxRenamePrefix) ||
		strings.HasPrefix(keyStr, mailboxSubscribePrefix) ||
		strings.HasPrefix(keyStr, mailboxTransferXPrefix) ||
		strings.HasPrefix(keyStr, mailboxAssignIDPrefix)
}

// ApplyMailboxCommand applies a synthetic mailbox command directly to the
// local Pebble store.
func ApplyMailboxCommand(ps *PebbleStore, cmd *bongov1.RaftCommand) (*MailboxCommandResult, error) {
	switch {
	case IsMailboxAppendCommand(cmd.Key):
		return applyMailboxAppend(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxCopyPrefix):
		return applyMailboxCopy(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxDeletePrefix):
		return nil, applyMailboxDelete(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxDeliverPrefix):
		return applyMailboxDelivery(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxExpungePrefix):
		return applyMailboxExpunge(ps, cmd, mailboxExpungePrefix)
	case strings.HasPrefix(string(cmd.Key), mailboxExpungeUIDsPrefix):
		return applyMailboxExpunge(ps, cmd, mailboxExpungeUIDsPrefix)
	case strings.HasPrefix(string(cmd.Key), mailboxMovePrefix):
		return applyMailboxMove(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxRenamePrefix):
		return nil, applyMailboxRename(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxSubscribePrefix):
		return nil, applyMailboxSubscribe(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxTransferXPrefix):
		return applyMailboxTransferX(ps, cmd)
	case strings.HasPrefix(string(cmd.Key), mailboxAssignIDPrefix):
		return nil, applyMailboxAssignID(ps, cmd)
	default:
		return nil, fmt.Errorf("not a synthetic mailbox command")
	}
}

// applyMailboxAppend applies a synthetic mailbox append command directly to the
// local Pebble store. It updates mailbox metadata and writes the mailbox
// message as one FSM-level operation.
func applyMailboxAppend(ps *PebbleStore, cmd *bongov1.RaftCommand) (*MailboxCommandResult, error) {
	rest := strings.TrimPrefix(string(cmd.Key), mailboxAppendPrefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, fmt.Errorf("invalid mailbox append key %q", string(cmd.Key))
	}
	userID, mailbox := parts[0], parts[1]

	var msg bongov1.MailboxMessage
	if err := proto.Unmarshal(cmd.Value, &msg); err != nil {
		return nil, fmt.Errorf("parsing mailbox append payload: %w", err)
	}
	if msg.MailGuid == "" {
		return nil, fmt.Errorf("mailbox append payload missing mail guid")
	}

	meta, err := readMailboxMeta(ps, userID, mailbox)
	if err != nil {
		return nil, err
	}
	uid := meta.UidNext
	meta.UidNext = uid + 1

	msg.Uid = uid
	if err := commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := writeMailboxMetaBatch(batch, userID, mailbox, meta); err != nil {
			return err
		}
		return writeMailboxMessageBatch(batch, userID, mailbox, uid, &msg)
	}); err != nil {
		return nil, err
	}

	return &MailboxCommandResult{
		NewMail: &MailboxNewMail{
			UserID:  userID,
			Mailbox: mailbox,
			UID:     uid,
			GUID:    msg.MailGuid,
		},
	}, nil
}

func applyMailboxDelivery(ps *PebbleStore, cmd *bongov1.RaftCommand) (*MailboxCommandResult, error) {
	userID, mailbox, err := parseMailboxScopedKey(cmd.Key, mailboxDeliverPrefix)
	if err != nil {
		return nil, err
	}

	var payload mailboxDeliveryPayload
	if err := json.Unmarshal(cmd.Value, &payload); err != nil {
		return nil, fmt.Errorf("parsing mailbox delivery payload: %w", err)
	}

	var meta bongov1.MailMeta
	if err := proto.Unmarshal(payload.Meta, &meta); err != nil {
		return nil, fmt.Errorf("parsing mail meta payload: %w", err)
	}
	if meta.Guid == "" {
		return nil, fmt.Errorf("mailbox delivery payload missing guid")
	}

	mbMeta, err := readOrInitMailboxMeta(ps, userID, mailbox)
	if err != nil {
		return nil, err
	}
	uid := mbMeta.UidNext
	mbMeta.UidNext = uid + 1

	msg := &bongov1.MailboxMessage{
		Uid:          uid,
		MailGuid:     meta.Guid,
		Flags:        payload.Flags,
		InternalDate: meta.ReceivedAt,
		Tags:         append([]string(nil), meta.Tags...),
	}

	if err := commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := batch.Set([]byte(fmt.Sprintf("/user/%s/mail/%s", userID, meta.Guid)), payload.Meta, nil); err != nil {
			return fmt.Errorf("writing mail meta: %w", err)
		}
		if err := writeMailboxMetaBatch(batch, userID, mailbox, mbMeta); err != nil {
			return err
		}
		return writeMailboxMessageBatch(batch, userID, mailbox, uid, msg)
	}); err != nil {
		return nil, err
	}

	return &MailboxCommandResult{
		NewMail: &MailboxNewMail{
			UserID:  userID,
			Mailbox: mailbox,
			UID:     uid,
			GUID:    meta.Guid,
			Meta:    &meta,
		},
	}, nil
}

func applyMailboxCopy(ps *PebbleStore, cmd *bongov1.RaftCommand) (*MailboxCommandResult, error) {
	userID, payload, err := parseMailboxTransferCommand(cmd.Key, cmd.Value, mailboxCopyPrefix)
	if err != nil {
		return nil, err
	}

	srcMsg, err := readMailboxMessage(ps, userID, payload.SrcMailbox, payload.SrcUID)
	if err != nil {
		return nil, fmt.Errorf("reading source message: %w", err)
	}

	dstMeta, err := readMailboxMeta(ps, userID, payload.DstMailbox)
	if err != nil {
		return nil, fmt.Errorf("reading dest mailbox: %w", err)
	}
	newUID := dstMeta.UidNext
	dstMeta.UidNext = newUID + 1

	newMsg := &bongov1.MailboxMessage{
		Uid:          newUID,
		MailGuid:     srcMsg.MailGuid,
		Flags:        srcMsg.Flags &^ FlagRecent,
		InternalDate: srcMsg.InternalDate,
		Tags:         append([]string(nil), srcMsg.Tags...),
	}
	if err := commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := writeMailboxMetaBatch(batch, userID, payload.DstMailbox, dstMeta); err != nil {
			return err
		}
		return writeMailboxMessageBatch(batch, userID, payload.DstMailbox, newUID, newMsg)
	}); err != nil {
		return nil, err
	}

	return &MailboxCommandResult{
		Arrivals: []MailboxMessageRef{{UserID: userID, Mailbox: payload.DstMailbox, UID: newUID}},
	}, nil
}

func applyMailboxDelete(ps *PebbleStore, cmd *bongov1.RaftCommand) error {
	userID, mailbox, err := parseMailboxScopedKey(cmd.Key, mailboxDeletePrefix)
	if err != nil {
		return err
	}
	if strings.EqualFold(mailbox, "INBOX") {
		return fmt.Errorf("cannot delete INBOX")
	}

	// A missing meta is tolerated (the delete then only clears stray
	// messages); any other read failure must not silently strand the id key.
	var id string
	meta, err := readMailboxMeta(ps, userID, mailbox)
	switch {
	case err == nil:
		id = meta.Id
	case !errors.Is(err, ErrNotFound):
		return fmt.Errorf("reading mailbox for delete: %w", err)
	}

	msgs, err := listMailboxMessages(ps, userID, mailbox)
	if err != nil {
		return fmt.Errorf("listing messages for delete: %w", err)
	}
	var removeIDKey bool
	if ValidMailboxID(id) {
		// Only remove the key while it still names this mailbox.
		if v, err := ps.Get(mailboxIDKey(userID, id)); err == nil {
			removeIDKey = string(v) == mailbox
		} else if !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("reading mailbox id key for delete: %w", err)
		}
	}
	return commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if removeIDKey {
			if err := batch.Delete(mailboxIDKey(userID, id), nil); err != nil {
				return fmt.Errorf("deleting mailbox id key: %w", err)
			}
		}
		for _, msg := range msgs {
			if err := batch.Delete(mailboxMsgKey(userID, mailbox, msg.Uid), nil); err != nil {
				return fmt.Errorf("deleting message %d: %w", msg.Uid, err)
			}
		}
		if err := batch.Delete(mailboxMetaKey(userID, mailbox), nil); err != nil {
			return fmt.Errorf("deleting mailbox meta: %w", err)
		}
		return nil
	})
}

func applyMailboxExpunge(ps *PebbleStore, cmd *bongov1.RaftCommand, prefix string) (*MailboxCommandResult, error) {
	userID, mailbox, err := parseMailboxScopedKey(cmd.Key, prefix)
	if err != nil {
		return nil, err
	}

	msgs, err := listMailboxMessages(ps, userID, mailbox)
	if err != nil {
		return nil, fmt.Errorf("listing for expunge: %w", err)
	}
	var only map[uint32]struct{}
	// Only the by-uid key reads a body. The flag-based key ignores any value,
	// exactly as earlier binaries do, so every node agrees on what it removes.
	// The by-uid command never falls back to the flag rule: a missing body is
	// an error, not "expunge everything flagged".
	if prefix == mailboxExpungeUIDsPrefix {
		if len(cmd.Value) == 0 {
			return nil, fmt.Errorf("mailbox expunge by uid: empty payload")
		}
		var payload mailboxExpungePayload
		if err := json.Unmarshal(cmd.Value, &payload); err != nil {
			return nil, fmt.Errorf("parsing mailbox expunge payload: %w", err)
		}
		only = make(map[uint32]struct{}, len(payload.UIDs))
		for _, uid := range payload.UIDs {
			only[uid] = struct{}{}
		}
	}
	// Which UIDs go is decided here and nowhere else: the flags are read on this
	// node, inside the serialised apply. A caller that recomputed the set before
	// issuing the command could disagree with what actually happened, and every
	// other node has no caller at all.
	var removed []MailboxMessageRef
	if err := commitSyncBatch(ps, func(batch *pebble.Batch) error {
		removed = removed[:0]
		for _, msg := range msgs {
			if only != nil {
				if _, ok := only[msg.Uid]; !ok {
					continue
				}
			} else if msg.Flags&FlagDeleted == 0 {
				continue
			}
			if err := batch.Delete(mailboxMsgKey(userID, mailbox, msg.Uid), nil); err != nil {
				return fmt.Errorf("expunging uid %d: %w", msg.Uid, err)
			}
			removed = append(removed, MailboxMessageRef{UserID: userID, Mailbox: mailbox, UID: msg.Uid})
		}
		return nil
	}); err != nil {
		return nil, err
	}

	return &MailboxCommandResult{Expunged: removed}, nil
}

func applyMailboxMove(ps *PebbleStore, cmd *bongov1.RaftCommand) (*MailboxCommandResult, error) {
	userID, payload, err := parseMailboxTransferCommand(cmd.Key, cmd.Value, mailboxMovePrefix)
	if err != nil {
		return nil, err
	}

	srcMsg, err := readMailboxMessage(ps, userID, payload.SrcMailbox, payload.SrcUID)
	if err != nil {
		return nil, fmt.Errorf("reading source message: %w", err)
	}

	dstMeta, err := readMailboxMeta(ps, userID, payload.DstMailbox)
	if err != nil {
		return nil, fmt.Errorf("reading dest mailbox: %w", err)
	}
	newUID := dstMeta.UidNext
	dstMeta.UidNext = newUID + 1

	newMsg := &bongov1.MailboxMessage{
		Uid:          newUID,
		MailGuid:     srcMsg.MailGuid,
		Flags:        srcMsg.Flags &^ FlagRecent,
		InternalDate: srcMsg.InternalDate,
		Tags:         append([]string(nil), srcMsg.Tags...),
	}
	if err := commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := writeMailboxMetaBatch(batch, userID, payload.DstMailbox, dstMeta); err != nil {
			return err
		}
		if err := writeMailboxMessageBatch(batch, userID, payload.DstMailbox, newUID, newMsg); err != nil {
			return err
		}
		if err := batch.Delete(mailboxMsgKey(userID, payload.SrcMailbox, payload.SrcUID), nil); err != nil {
			return fmt.Errorf("deleting source message: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// A move is a removal and an arrival, and watchers of each mailbox care
	// about only their half. The destination UID is the one allocated here, not
	// one guessed from the mailbox's uid_next after the fact.
	return &MailboxCommandResult{
		Expunged: []MailboxMessageRef{{UserID: userID, Mailbox: payload.SrcMailbox, UID: payload.SrcUID}},
		Arrivals: []MailboxMessageRef{{UserID: userID, Mailbox: payload.DstMailbox, UID: newUID}},
	}, nil
}

func applyMailboxRename(ps *PebbleStore, cmd *bongov1.RaftCommand) error {
	userID, payload, err := parseMailboxRenameCommand(cmd.Key, cmd.Value)
	if err != nil {
		return err
	}
	if strings.EqualFold(payload.OldName, "INBOX") {
		return fmt.Errorf("cannot rename INBOX")
	}

	oldMeta, err := readMailboxMeta(ps, userID, payload.OldName)
	if err != nil {
		return fmt.Errorf("reading old mailbox: %w", err)
	}

	// Refuse to overwrite. Writing oldMeta over an existing target would
	// orphan its messages under a mismatched uid_next, and new == old would
	// write then delete the same keys, wiping the mailbox. This runs inside
	// the FSM so it holds under races and on followers.
	if strings.EqualFold(payload.NewName, "INBOX") || payload.NewName == payload.OldName {
		return fmt.Errorf("mailbox %q already exists", payload.NewName)
	}
	if _, err := ps.Get(mailboxMetaKey(userID, payload.NewName)); err == nil {
		return fmt.Errorf("mailbox %q already exists", payload.NewName)
	} else if !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("checking rename target: %w", err)
	}

	newMeta := &bongov1.MailboxMeta{
		Name:        payload.NewName,
		UidValidity: oldMeta.UidValidity,
		UidNext:     oldMeta.UidNext,
		// Carried over so a rename does not silently resubscribe a folder the
		// user had unsubscribed. It is the same mailbox under a new name.
		Unsubscribed: oldMeta.Unsubscribed,
		// The id is the stable handle grants hold; keeping it is what makes
		// a rename need no grant change.
		Id: oldMeta.Id,
	}
	msgs, err := listMailboxMessages(ps, userID, payload.OldName)
	if err != nil {
		return fmt.Errorf("listing messages for rename: %w", err)
	}
	return commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := writeMailboxMetaBatch(batch, userID, payload.NewName, newMeta); err != nil {
			return err
		}
		if ValidMailboxID(newMeta.Id) {
			// Keyed by id, so moving it is an overwrite of the value.
			if err := batch.Set(mailboxIDKey(userID, newMeta.Id), []byte(payload.NewName), nil); err != nil {
				return fmt.Errorf("moving mailbox id key: %w", err)
			}
		}
		for _, msg := range msgs {
			if err := writeMailboxMessageBatch(batch, userID, payload.NewName, msg.Uid, msg); err != nil {
				return err
			}
			if err := batch.Delete(mailboxMsgKey(userID, payload.OldName, msg.Uid), nil); err != nil {
				return fmt.Errorf("deleting old mailbox message %d: %w", msg.Uid, err)
			}
		}
		if err := batch.Delete(mailboxMetaKey(userID, payload.OldName), nil); err != nil {
			return fmt.Errorf("deleting old mailbox meta: %w", err)
		}
		return nil
	})
}

// applyMailboxSubscribe records a mailbox's subscription state.
//
// It is a synthetic command rather than a plain PUT of a client-marshalled
// MailboxMeta because the read-modify-write has to happen here, inside the FSM
// apply that Raft serialises. A SUBSCRIBE that marshalled the whole meta on the
// session's side would carry a stale uid_next and could roll back a delivery
// that committed in between, handing the next message a duplicate UID.
func applyMailboxSubscribe(ps *PebbleStore, cmd *bongov1.RaftCommand) error {
	userID, mailbox, err := parseMailboxScopedKey(cmd.Key, mailboxSubscribePrefix)
	if err != nil {
		return err
	}
	var payload mailboxSubscribePayload
	if err := json.Unmarshal(cmd.Value, &payload); err != nil {
		return fmt.Errorf("parsing mailbox subscribe payload: %w", err)
	}

	meta, err := readMailboxMeta(ps, userID, mailbox)
	if err != nil {
		return fmt.Errorf("reading mailbox for subscribe: %w", err)
	}
	meta.Unsubscribed = !payload.Subscribed

	return commitSyncBatch(ps, func(batch *pebble.Batch) error {
		return writeMailboxMetaBatch(batch, userID, mailbox, meta)
	})
}

// applyMailboxAssignID gives a mailbox an id once. The first id wins: when the
// mailbox already has one the command is a no-op, which is how concurrent
// assigns end up with a single id. The check lives here, inside the serialised
// apply, not in the caller.
func applyMailboxAssignID(ps *PebbleStore, cmd *bongov1.RaftCommand) error {
	userID, mailbox, err := parseMailboxScopedKey(cmd.Key, mailboxAssignIDPrefix)
	if err != nil {
		return err
	}
	var payload mailboxAssignIDPayload
	if err := json.Unmarshal(cmd.Value, &payload); err != nil {
		return fmt.Errorf("parsing mailbox assign id payload: %w", err)
	}
	if !ValidMailboxID(payload.ID) {
		return fmt.Errorf("invalid mailbox id")
	}

	meta, err := readMailboxMeta(ps, userID, mailbox)
	if err != nil {
		return fmt.Errorf("reading mailbox for id assignment: %w", err)
	}
	if meta.Id != "" {
		return nil
	}
	if _, err := ps.Get(mailboxIDKey(userID, payload.ID)); err == nil {
		return fmt.Errorf("mailbox id already in use")
	} else if !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("checking mailbox id: %w", err)
	}

	meta.Id = payload.ID
	return commitSyncBatch(ps, func(batch *pebble.Batch) error {
		if err := writeMailboxMetaBatch(batch, userID, mailbox, meta); err != nil {
			return err
		}
		if err := batch.Set(mailboxIDKey(userID, payload.ID), []byte(mailbox), nil); err != nil {
			return fmt.Errorf("writing mailbox id key: %w", err)
		}
		return nil
	})
}

func readMailboxMeta(ps *PebbleStore, userID, mailbox string) (*bongov1.MailboxMeta, error) {
	data, err := ps.Get(mailboxMetaKey(userID, mailbox))
	if err != nil {
		return nil, fmt.Errorf("reading mailbox %q: %w", mailbox, err)
	}
	var meta bongov1.MailboxMeta
	if err := proto.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parsing mailbox meta: %w", err)
	}
	return &meta, nil
}

func readOrInitMailboxMeta(ps *PebbleStore, userID, mailbox string) (*bongov1.MailboxMeta, error) {
	meta, err := readMailboxMeta(ps, userID, mailbox)
	if err == nil {
		return meta, nil
	}
	if strings.Contains(err.Error(), ErrNotFound.Error()) {
		return &bongov1.MailboxMeta{
			Name:        mailbox,
			UidValidity: 1,
			UidNext:     1,
		}, nil
	}
	return nil, err
}

func parseMailboxScopedKey(key []byte, prefix string) (string, string, error) {
	rest := strings.TrimPrefix(string(key), prefix)
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid mailbox-scoped key %q", string(key))
	}
	return parts[0], parts[1], nil
}

func writeMailboxMetaBatch(batch *pebble.Batch, userID, mailbox string, meta *bongov1.MailboxMeta) error {
	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshaling mailbox meta: %w", err)
	}
	if err := batch.Set(mailboxMetaKey(userID, mailbox), metaBytes, nil); err != nil {
		return fmt.Errorf("updating mailbox meta: %w", err)
	}
	return nil
}

func readMailboxMessage(ps *PebbleStore, userID, mailbox string, uid uint32) (*bongov1.MailboxMessage, error) {
	data, err := ps.Get(mailboxMsgKey(userID, mailbox, uid))
	if err != nil {
		return nil, fmt.Errorf("reading mailbox message: %w", err)
	}
	var msg bongov1.MailboxMessage
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("parsing mailbox message: %w", err)
	}
	return &msg, nil
}

func writeMailboxMessageBatch(batch *pebble.Batch, userID, mailbox string, uid uint32, msg *bongov1.MailboxMessage) error {
	msgBytes, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling mailbox message: %w", err)
	}
	if err := batch.Set(mailboxMsgKey(userID, mailbox, uid), msgBytes, nil); err != nil {
		return fmt.Errorf("writing mailbox message: %w", err)
	}
	return nil
}

// commitSyncBatch runs fn against one Pebble batch and commits it with
// pebble.Sync, so every write fn makes lands together or not at all. It is the
// shared primitive behind the synthetic mailbox and queue commands.
//
// It is a var rather than a plain func so tests can substitute
// a commit that aborts after the batch is populated, simulating a crash in the
// window the batch exists to close. That is the only way to observe the
// all-or-nothing guarantee: with every write inside the batch an aborted commit
// leaves nothing behind, and a write hoisted out of it survives and is visible.
// See TestMailboxDeliveryIsAllOrNothing.
var commitSyncBatch = func(ps *PebbleStore, fn func(batch *pebble.Batch) error) error {
	batch := ps.db.NewBatch()
	defer batch.Close()
	if err := fn(batch); err != nil {
		return err
	}
	if err := batch.Commit(pebble.Sync); err != nil {
		return fmt.Errorf("committing mailbox batch: %w", err)
	}
	return nil
}

func listMailboxMessages(ps *PebbleStore, userID, mailbox string) ([]*bongov1.MailboxMessage, error) {
	iter, err := ps.PrefixScan(mailboxMsgPrefix(userID, mailbox))
	if err != nil {
		return nil, fmt.Errorf("listing messages: %w", err)
	}
	defer iter.Close()

	var msgs []*bongov1.MailboxMessage
	for iter.Next() {
		val, err := iter.Value()
		if err != nil {
			return nil, fmt.Errorf("reading message: %w", err)
		}
		var msg bongov1.MailboxMessage
		if err := proto.Unmarshal(val, &msg); err != nil {
			return nil, fmt.Errorf("parsing mailbox message: %w", err)
		}
		msgs = append(msgs, &msg)
	}
	return msgs, nil
}

func parseMailboxTransferCommand(key, value []byte, prefix string) (string, mailboxTransferPayload, error) {
	userID := strings.TrimPrefix(string(key), prefix)
	if userID == "" {
		return "", mailboxTransferPayload{}, fmt.Errorf("invalid mailbox transfer key %q", string(key))
	}
	var payload mailboxTransferPayload
	if err := json.Unmarshal(value, &payload); err != nil {
		return "", mailboxTransferPayload{}, fmt.Errorf("parsing mailbox transfer payload: %w", err)
	}
	if payload.SrcMailbox == "" || payload.DstMailbox == "" || payload.SrcUID == 0 {
		return "", mailboxTransferPayload{}, fmt.Errorf("invalid mailbox transfer payload")
	}
	return userID, payload, nil
}

func parseMailboxRenameCommand(key, value []byte) (string, mailboxRenamePayload, error) {
	userID := strings.TrimPrefix(string(key), mailboxRenamePrefix)
	if userID == "" {
		return "", mailboxRenamePayload{}, fmt.Errorf("invalid mailbox rename key %q", string(key))
	}
	var payload mailboxRenamePayload
	if err := json.Unmarshal(value, &payload); err != nil {
		return "", mailboxRenamePayload{}, fmt.Errorf("parsing mailbox rename payload: %w", err)
	}
	if payload.OldName == "" || payload.NewName == "" {
		return "", mailboxRenamePayload{}, fmt.Errorf("invalid mailbox rename payload")
	}
	return userID, payload, nil
}

// ListMailboxes returns all mailboxes for a user.
func (ms *MailboxStore) ListMailboxes(userID string) ([]*bongov1.MailboxMeta, error) {
	prefix := mailboxPrefix(userID)
	iter, err := ms.store.PrefixScan(prefix)
	if err != nil {
		return nil, fmt.Errorf("listing mailboxes: %w", err)
	}
	defer iter.Close()

	seen := make(map[string]bool)
	var result []*bongov1.MailboxMeta

	for iter.Next() {
		key := string(iter.Key())
		if !strings.HasSuffix(key, "/meta") {
			continue
		}
		val, err := iter.Value()
		if err != nil {
			return nil, fmt.Errorf("reading mailbox meta: %w", err)
		}
		var meta bongov1.MailboxMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			continue
		}
		if !seen[meta.Name] {
			seen[meta.Name] = true
			result = append(result, &meta)
		}
	}
	return result, nil
}

// GetMailbox returns the metadata for a single mailbox.
func (ms *MailboxStore) GetMailbox(userID, name string) (*bongov1.MailboxMeta, error) {
	data, err := ms.store.Get(mailboxMetaKey(userID, name))
	if err != nil {
		return nil, fmt.Errorf("mailbox %q: %w", name, err)
	}
	var meta bongov1.MailboxMeta
	if err := proto.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parsing mailbox meta: %w", err)
	}
	return &meta, nil
}

// CreateMailbox creates a new mailbox via Raft.
func (ms *MailboxStore) CreateMailbox(userID, name string) error {
	// Check if it already exists.
	if _, err := ms.store.Get(mailboxMetaKey(userID, name)); err == nil {
		return fmt.Errorf("mailbox %q already exists", name)
	}

	meta := &bongov1.MailboxMeta{
		Name:        name,
		UidValidity: uint32(time.Now().Unix() & 0xffffffff),
		UidNext:     1,
	}
	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshaling mailbox meta: %w", err)
	}

	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxMetaKey(userID, name),
		Value: metaBytes,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// ErrMailboxGrantsNotRevoked reports that a mailbox was deleted but revoking
// the grants on it failed. The delete is complete; the caller must not treat it
// as a failed delete.
var ErrMailboxGrantsNotRevoked = errors.New("mailbox deleted but its grants were not revoked")

// DeleteMailbox deletes a mailbox and all its messages via Raft.
// INBOX cannot be deleted per IMAP spec.
//
// A mailbox that was ever shared carries an id, and the grants on it are
// revoked in a second command after the delete. The two are not atomic, and the
// revoke is best-effort: if it fails the mailbox IS gone and the error wraps
// ErrMailboxGrantsNotRevoked, which callers should log and not report as a
// failed delete (a retry would only find no such mailbox). The leftover grants
// are inert, because the delete removes the id key and MailboxNameByID checks
// the meta, and ids are random so a recreated folder never inherits them; the
// leader's orphan sweep removes them. A mailbox with no id issues no ACL
// command.
//
// The id is read first, because the delete removes it. A read failure other
// than ErrNotFound stops before anything is written. Two races sit between
// that read and the delete:
//
//   - An id assigned and shared in between is not revoked here; the orphan
//     sweep removes it.
//   - A rename in between moves the mailbox, id and grants to the new name, so
//     the delete finds nothing under the old name. Revoking by id would then
//     strip the grants of a mailbox that still exists. So the revoke runs only
//     once MailboxNameByID confirms the id no longer resolves; while it still
//     does, nothing is revoked and the result wraps ErrNotFound, the answer
//     for deleting a name that does not exist. Any other error from that check
//     also skips the revoke (wrapped in ErrMailboxGrantsNotRevoked), because
//     an inert leftover grant is the lesser harm.
func (ms *MailboxStore) DeleteMailbox(userID, name string) error {
	if strings.EqualFold(name, "INBOX") {
		return fmt.Errorf("cannot delete INBOX")
	}
	var id string
	meta, err := ms.GetMailbox(userID, name)
	switch {
	case err == nil:
		id = meta.Id
	case errors.Is(err, ErrNotFound):
	default:
		return fmt.Errorf("reading mailbox before delete: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:  bongov1.Op_OP_PUT,
		Key: mailboxDeleteKey(userID, name),
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return err
	}
	if !ValidMailboxID(id) {
		return nil
	}
	switch _, err := ms.MailboxNameByID(userID, id); {
	case err == nil:
		return fmt.Errorf("mailbox %q (renamed before the delete): %w", name, ErrNotFound)
	case !errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: confirming the mailbox is gone: %w", ErrMailboxGrantsNotRevoked, err)
	}
	if err := RevokeResourceGrants(ms.applier, ACLKindMailbox, userID, id); err != nil {
		return fmt.Errorf("%w: %w", ErrMailboxGrantsNotRevoked, err)
	}
	return nil
}

// RenameMailbox renames a mailbox via Raft.
func (ms *MailboxStore) RenameMailbox(userID, oldName, newName string) error {
	if strings.EqualFold(oldName, "INBOX") {
		return fmt.Errorf("cannot rename INBOX")
	}
	payload, err := json.Marshal(mailboxRenamePayload{OldName: oldName, NewName: newName})
	if err != nil {
		return fmt.Errorf("marshaling mailbox rename payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxRenameKey(userID),
		Value: payload,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// SetSubscribed records the IMAP subscription state of a mailbox via Raft.
//
// A mailbox that does not exist is an error here. RFC 3501 section 6.3.6 makes
// that optional for SUBSCRIBE ("a server MAY validate the mailbox argument"),
// and section 6.3.7 expects UNSUBSCRIBE to succeed on a name whose mailbox is
// gone, so the IMAP session maps ErrNotFound to OK for UNSUBSCRIBE. State is
// stored on the mailbox meta, so a subscription can never outlive its mailbox
// and there is never a stale one left to remove.
//
// The check is duplicated in applyMailboxSubscribe, which is the one that
// holds under a race with DELETE and on a follower replaying the log. This one
// fails fast with the mailbox name in the message and spares the cluster a
// Raft round trip for a command that cannot apply.
func (ms *MailboxStore) SetSubscribed(userID, name string, subscribed bool) error {
	if _, err := ms.GetMailbox(userID, name); err != nil {
		return err
	}
	payload, err := json.Marshal(mailboxSubscribePayload{Subscribed: subscribed})
	if err != nil {
		return fmt.Errorf("marshaling mailbox subscribe payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxSubscribeKey(userID, name),
		Value: payload,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// EnsureMailboxID returns the stable id of a mailbox, assigning one first when
// it has none. The GetMailbox check is only a fast path: the FSM keeps the first
// id, so a caller that loses a race re-reads and gets the winner's id.
func (ms *MailboxStore) EnsureMailboxID(userID, name string) (string, error) {
	meta, err := ms.GetMailbox(userID, name)
	if err != nil {
		return "", err
	}
	if meta.Id != "" {
		return meta.Id, nil
	}

	raw := make([]byte, mailboxIDLen/2)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generating mailbox id: %w", err)
	}
	payload, err := json.Marshal(mailboxAssignIDPayload{ID: hex.EncodeToString(raw)})
	if err != nil {
		return "", fmt.Errorf("marshaling mailbox assign id payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxAssignIDKey(userID, name),
		Value: payload,
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return "", fmt.Errorf("assigning id to mailbox %q: %w", name, err)
	}

	meta, err = ms.GetMailbox(userID, name)
	if err != nil {
		return "", err
	}
	if meta.Id == "" {
		return "", fmt.Errorf("mailbox %q has no id after assignment", name)
	}
	return meta.Id, nil
}

// MailboxNameByID resolves a mailbox id to its current name with two point
// reads and no scan. The id comes from untrusted input, so anything that is
// not valid hex is ErrNotFound. The second read checks the mailbox still
// carries the id, which turns a stale lookup key (left by a node on an older
// binary, or a CreateMailbox race) into ErrNotFound.
func (ms *MailboxStore) MailboxNameByID(userID, id string) (string, error) {
	if !ValidMailboxID(id) {
		return "", ErrNotFound
	}
	v, err := ms.store.Get(mailboxIDKey(userID, id))
	if err != nil {
		return "", fmt.Errorf("mailbox id %s: %w", id, err)
	}
	name := string(v)
	meta, err := ms.GetMailbox(userID, name)
	if err != nil {
		return "", err
	}
	if meta.Id != id {
		return "", fmt.Errorf("mailbox id %s: %w", id, ErrNotFound)
	}
	return name, nil
}

// EnsureDefaultMailboxes idempotently creates the standard IMAP mailboxes.
func (ms *MailboxStore) EnsureDefaultMailboxes(userID string) error {
	for _, name := range DefaultMailboxes {
		if _, err := ms.store.Get(mailboxMetaKey(userID, name)); err == nil {
			continue // already exists
		}
		if err := ms.CreateMailbox(userID, name); err != nil {
			// Ignore "already exists" race.
			if !strings.Contains(err.Error(), "already exists") {
				return fmt.Errorf("creating mailbox %q: %w", name, err)
			}
		}
	}
	return nil
}

// ListMessages returns all messages in a mailbox, ordered by UID.
func (ms *MailboxStore) ListMessages(userID, mailbox string) ([]*bongov1.MailboxMessage, error) {
	prefix := mailboxMsgPrefix(userID, mailbox)
	iter, err := ms.store.PrefixScan(prefix)
	if err != nil {
		return nil, fmt.Errorf("listing messages: %w", err)
	}
	defer iter.Close()

	var msgs []*bongov1.MailboxMessage
	for iter.Next() {
		val, err := iter.Value()
		if err != nil {
			return nil, fmt.Errorf("reading message: %w", err)
		}
		var msg bongov1.MailboxMessage
		if err := proto.Unmarshal(val, &msg); err != nil {
			continue
		}
		msgs = append(msgs, &msg)
	}
	return msgs, nil
}

// ListMessagesAfter returns the messages in a mailbox whose UID is greater
// than afterUID, ordered by UID. It reads only those keys, so its cost is the
// number of messages returned rather than the size of the mailbox; IMAP IDLE
// uses it to pick up new mail.
//
// Message keys carry the UID as ten zero-padded digits (mailboxMsgKey), which
// is the full width of a uint32, so key order is numeric UID order and the
// scan can start at afterUID+1. A key under the prefix that is not exactly a
// ten-digit UID belongs to a child mailbox whose name ends in "msg" (its meta
// and messages share this prefix) and is skipped.
//
// Unlike ListMessages, an unreadable message is an error rather than skipped:
// a caller relying on this for an incremental view needs to know it is not
// complete, and can fall back to ListMessages.
func (ms *MailboxStore) ListMessagesAfter(userID, mailbox string, afterUID uint32) ([]*bongov1.MailboxMessage, error) {
	if afterUID == math.MaxUint32 {
		return nil, nil
	}
	prefix := mailboxMsgPrefix(userID, mailbox)
	iter, err := ms.store.RangeScan(mailboxMsgKey(userID, mailbox, afterUID+1), prefixUpperBound(prefix))
	if err != nil {
		return nil, fmt.Errorf("listing messages after uid %d: %w", afterUID, err)
	}
	defer iter.Close()

	var msgs []*bongov1.MailboxMessage
	for iter.Next() {
		if !isMailboxMsgKey(iter.Key(), len(prefix)) {
			continue
		}
		val, err := iter.Value()
		if err != nil {
			return nil, fmt.Errorf("reading message: %w", err)
		}
		var msg bongov1.MailboxMessage
		if err := proto.Unmarshal(val, &msg); err != nil {
			return nil, fmt.Errorf("parsing mailbox message: %w", err)
		}
		msgs = append(msgs, &msg)
	}
	return msgs, nil
}

// isMailboxMsgKey reports whether key is a message key: the prefix (of length
// prefixLen) followed by exactly ten decimal digits.
func isMailboxMsgKey(key []byte, prefixLen int) bool {
	suffix := key[prefixLen:]
	if len(suffix) != 10 {
		return false
	}
	for _, c := range suffix {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ListMessagesPaged returns a page of messages in a mailbox, ordered by UID descending (newest first).
// offset is 0-based, limit is max messages to return.
func (ms *MailboxStore) ListMessagesPaged(userID, mailbox string, offset, limit int) ([]*bongov1.MailboxMessage, int, error) {
	all, err := ms.ListMessages(userID, mailbox)
	if err != nil {
		return nil, 0, err
	}

	total := len(all)

	// Reverse to show newest first.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}

	if offset >= len(all) {
		return nil, total, nil
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	return all[offset:end], total, nil
}

// CountMessages returns the total, recent, and unseen counts for a mailbox.
func (ms *MailboxStore) CountMessages(userID, mailbox string) (total, recent, unseen uint32, err error) {
	msgs, err := ms.ListMessages(userID, mailbox)
	if err != nil {
		return 0, 0, 0, err
	}
	for _, msg := range msgs {
		total++
		if msg.Flags&FlagRecent != 0 {
			recent++
		}
		if msg.Flags&FlagSeen == 0 {
			unseen++
		}
	}
	return total, recent, unseen, nil
}

// VirtualMailboxes are special virtual folder names.
var VirtualMailboxes = map[string]bool{
	"unread":   true,
	"starred":  true,
	"all-mail": true,
}

// located pairs a message with the real mailbox it lives in.
type located struct {
	msg     *bongov1.MailboxMessage
	mailbox string
}

// pageLocated reverses all (newest first), applies offset and limit, and
// splits the result into parallel message and mailbox-name slices so the two
// can never fall out of step.
func pageLocated(all []located, offset, limit int) ([]*bongov1.MailboxMessage, []string, int) {
	total := len(all)
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if offset >= len(all) {
		return nil, nil, total
	}
	end := offset + limit
	if end > len(all) {
		end = len(all)
	}
	page := all[offset:end]
	msgs := make([]*bongov1.MailboxMessage, len(page))
	names := make([]string, len(page))
	for i, l := range page {
		msgs[i], names[i] = l.msg, l.mailbox
	}
	return msgs, names, total
}

// virtualExcluded are the folders the virtual mailboxes (All Mail, Unread and
// Starred) never list. A message in Trash has been deleted and one in Junk was
// judged spam, so neither belongs in an everyday view: "delete" must take a
// message out of All Mail, and spam must not raise the Unread count or sit
// among starred mail. Sent and Drafts stay, unlike in the header views.
var virtualExcluded = []string{"Junk", "Trash"}

// VirtualExcludes reports whether the virtual mailboxes skip a mailbox: Junk
// and Trash, and any folder below them.
func VirtualExcludes(mailbox string) bool {
	return inOrBelow(mailbox, virtualExcluded)
}

// InOrBelowJunk reports whether mailbox is Junk or a folder below it. Trash is
// not included: unsubscribing is refused for spam, not for deleted mail.
func InOrBelowJunk(mailbox string) bool {
	return inOrBelow(mailbox, []string{"Junk"})
}

// InOrBelowTrash reports whether mailbox is Trash or a folder below it.
func InOrBelowTrash(mailbox string) bool {
	return inOrBelow(mailbox, []string{"Trash"})
}

// inOrBelow reports whether mailbox is one of names or a folder below one.
// "Trash/Old" is below Trash; "Trashcan" is not.
func inOrBelow(mailbox string, names []string) bool {
	for _, name := range names {
		if mailbox == name || strings.HasPrefix(mailbox, name+"/") {
			return true
		}
	}
	return false
}

// ListVirtualMessages returns messages matching a virtual folder filter across
// the user's mailboxes, skipping those VirtualExcludes names. The second result
// holds the real mailbox of each message, index for index, because UIDs are
// only unique within one mailbox.
func (ms *MailboxStore) ListVirtualMessages(userID, virtual string, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	mailboxes, err := ms.ListMailboxes(userID)
	if err != nil {
		return nil, nil, 0, err
	}

	var all []located
	for _, mb := range mailboxes {
		if VirtualExcludes(mb.Name) {
			continue
		}
		msgs, err := ms.ListMessages(userID, mb.Name)
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			switch virtual {
			case "unread":
				if msg.Flags&FlagSeen == 0 {
					all = append(all, located{msg, mb.Name})
				}
			case "starred":
				if msg.Flags&FlagFlagged != 0 {
					all = append(all, located{msg, mb.Name})
				}
			case "all-mail":
				all = append(all, located{msg, mb.Name})
			}
		}
	}

	msgs, names, total := pageLocated(all, offset, limit)
	return msgs, names, total, nil
}

// ListMessagesByGUIDs returns paged MailboxMessage records whose MailGuid is in the
// provided set, with the real mailbox of each one in the second result. It scans
// all mailboxes for the user and filters by GUID membership.
// No sort by InternalDate is applied: the messages are gathered mailbox by
// mailbox, in UID order within each, and the whole list is then reversed
// (see pageLocated), so the order is "last mailbox, highest UID first" rather
// than newest first across mailboxes.
func (ms *MailboxStore) ListMessagesByGUIDs(userID string, guidSet map[string]bool, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	mailboxes, err := ms.ListMailboxes(userID)
	if err != nil {
		return nil, nil, 0, err
	}

	var all []located
	for _, mb := range mailboxes {
		msgs, err := ms.ListMessages(userID, mb.Name)
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			if guidSet[msg.MailGuid] {
				all = append(all, located{msg, mb.Name})
			}
		}
	}

	msgs, names, total := pageLocated(all, offset, limit)
	return msgs, names, total, nil
}

// headerViewExcluded are the folders a header-based view never lists.
var headerViewExcluded = []string{"Junk", "Trash", "Sent", "Drafts"}

// HeaderViewExcludes reports whether the header-based views skip a mailbox:
// Junk, Trash, Sent and Drafts, and any folder below them.
func HeaderViewExcludes(mailbox string) bool {
	return inOrBelow(mailbox, headerViewExcluded)
}

// ListViewMessages returns the messages whose MailGuid is in guidSet, from
// INBOX and the user's other folders (never Junk, Trash, Sent or Drafts),
// newest first by InternalDate across all folders. The second result holds the
// real mailbox of each message, index for index. The total counts every match,
// not just the requested page.
func (ms *MailboxStore) ListViewMessages(userID string, guidSet map[string]bool, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	return ms.ListViewMessagesFiltered(userID, guidSet, nil, offset, limit)
}

// ListViewMessagesFiltered is ListViewMessages with a predicate: a message
// that is in guidSet is kept only when keep returns true for it (nil keeps
// every one). The predicate runs before paging, so the total and the page both
// count only the messages it kept.
func (ms *MailboxStore) ListViewMessagesFiltered(userID string, guidSet map[string]bool, keep func(*bongov1.MailboxMessage) bool, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	return ms.ListGUIDMessages(userID, guidSet, HeaderViewExcludes, keep, offset, limit)
}

// ListGUIDMessages is ListViewMessagesFiltered with the folder exclusion
// chosen by the caller: a mailbox for which exclude returns true is skipped
// (nil skips none). Only mailboxes that still hold a MailboxMessage for a guid
// can list it, so an expunged or moved-away message is never returned from a
// folder it left.
func (ms *MailboxStore) ListGUIDMessages(userID string, guidSet map[string]bool, exclude func(string) bool, keep func(*bongov1.MailboxMessage) bool, offset, limit int) ([]*bongov1.MailboxMessage, []string, int, error) {
	if len(guidSet) == 0 {
		return nil, nil, 0, nil
	}
	mailboxes, err := ms.ListMailboxes(userID)
	if err != nil {
		return nil, nil, 0, err
	}

	var all []located
	for _, mb := range mailboxes {
		if exclude != nil && exclude(mb.Name) {
			continue
		}
		msgs, err := ms.ListMessages(userID, mb.Name)
		if err != nil {
			continue
		}
		for _, msg := range msgs {
			if guidSet[msg.MailGuid] && (keep == nil || keep(msg)) {
				all = append(all, located{msg, mb.Name})
			}
		}
	}

	// Mailboxes are scanned one after another, so the scan order is not a date
	// order across folders. Ties fall back to a stable, total order.
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.msg.InternalDate != b.msg.InternalDate {
			return a.msg.InternalDate > b.msg.InternalDate
		}
		if a.mailbox != b.mailbox {
			return a.mailbox < b.mailbox
		}
		return a.msg.Uid > b.msg.Uid
	})
	total := len(all)
	if offset >= total {
		return nil, nil, total, nil
	}
	end := total
	if limit < total-offset {
		end = offset + limit
	}
	page := all[offset:end]
	msgs := make([]*bongov1.MailboxMessage, len(page))
	names := make([]string, len(page))
	for i, l := range page {
		msgs[i], names[i] = l.msg, l.mailbox
	}
	return msgs, names, total, nil
}

// UnreadCount returns the number of unread messages in a single mailbox for a
// user. Used for the sidebar badge, which reflects actionable INBOX mail rather
// than the sum across Sent/Trash/Junk (see TotalUnreadCount).
func (ms *MailboxStore) UnreadCount(userID, mailbox string) int {
	_, _, unseen, _ := ms.CountMessages(userID, mailbox)
	return int(unseen)
}

// TotalUnreadCount returns the total number of unread messages across all mailboxes for a user.
func (ms *MailboxStore) TotalUnreadCount(userID string) int {
	mailboxes, err := ms.ListMailboxes(userID)
	if err != nil {
		return 0
	}
	var count int
	for _, mb := range mailboxes {
		_, _, unseen, _ := ms.CountMessages(userID, mb.Name)
		count += int(unseen)
	}
	return count
}

// IMAP flag constants (bitfield).
const (
	FlagSeen     uint32 = 1
	FlagAnswered uint32 = 2
	FlagFlagged  uint32 = 4
	FlagDeleted  uint32 = 8
	FlagDraft    uint32 = 16
	FlagRecent   uint32 = 32
)

// GetMessage returns a single message by UID.
func (ms *MailboxStore) GetMessage(userID, mailbox string, uid uint32) (*bongov1.MailboxMessage, error) {
	data, err := ms.store.Get(mailboxMsgKey(userID, mailbox, uid))
	if err != nil {
		return nil, fmt.Errorf("message uid %d: %w", uid, err)
	}
	var msg bongov1.MailboxMessage
	if err := proto.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("parsing message: %w", err)
	}
	return &msg, nil
}

// SetFlags replaces the flags for a message via Raft.
func (ms *MailboxStore) SetFlags(userID, mailbox string, uid, flags uint32) error {
	msg, err := ms.GetMessage(userID, mailbox, uid)
	if err != nil {
		return err
	}
	msg.Flags = flags
	return ms.writeMessage(userID, mailbox, uid, msg)
}

// AddFlags adds (OR) flags to a message via Raft.
func (ms *MailboxStore) AddFlags(userID, mailbox string, uid, flags uint32) error {
	msg, err := ms.GetMessage(userID, mailbox, uid)
	if err != nil {
		return err
	}
	msg.Flags |= flags
	return ms.writeMessage(userID, mailbox, uid, msg)
}

// RemoveFlags clears (AND NOT) flags from a message via Raft.
func (ms *MailboxStore) RemoveFlags(userID, mailbox string, uid, flags uint32) error {
	msg, err := ms.GetMessage(userID, mailbox, uid)
	if err != nil {
		return err
	}
	msg.Flags &^= flags
	return ms.writeMessage(userID, mailbox, uid, msg)
}

// CopyMessage copies a message from one mailbox to another via Raft.
func (ms *MailboxStore) CopyMessage(userID, srcMailbox string, uid uint32, dstMailbox string) error {
	payload, err := json.Marshal(mailboxTransferPayload{
		SrcMailbox: srcMailbox,
		SrcUID:     uid,
		DstMailbox: dstMailbox,
	})
	if err != nil {
		return fmt.Errorf("marshaling mailbox copy payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxCopyKey(userID),
		Value: payload,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// MoveMessage moves a message from one mailbox to another via Raft.
func (ms *MailboxStore) MoveMessage(userID, srcMailbox string, uid uint32, dstMailbox string) error {
	payload, err := json.Marshal(mailboxTransferPayload{
		SrcMailbox: srcMailbox,
		SrcUID:     uid,
		DstMailbox: dstMailbox,
	})
	if err != nil {
		return fmt.Errorf("marshaling mailbox move payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxMoveKey(userID),
		Value: payload,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// OrphanedMailGUIDs returns mail GUIDs whose MailMeta exists in Pebble but which
// no MailboxMessage in any of the user's mailboxes references — e.g. metadata
// left behind by EXPUNGE, which deletes the mailbox entry but not the MailMeta.
// Results are restricted to MailMeta older than minAge so the sweep never races
// with in-flight delivery that writes the MailMeta just before the mailbox entry.
// Read-only.
func (ms *MailboxStore) OrphanedMailGUIDs(userID string, minAge time.Duration) ([]string, error) {
	// Set of GUIDs still referenced by a live mailbox message.
	referenced := make(map[string]bool)
	mailboxes, err := ms.ListMailboxes(userID)
	if err != nil {
		return nil, fmt.Errorf("listing mailboxes: %w", err)
	}
	for _, mb := range mailboxes {
		msgs, err := listMailboxMessages(ms.store, userID, mb.Name)
		if err != nil {
			return nil, fmt.Errorf("listing messages in %q: %w", mb.Name, err)
		}
		for _, m := range msgs {
			referenced[m.MailGuid] = true
		}
	}

	prefix := mailMetaPrefix(userID)
	iter, err := ms.store.PrefixScan(prefix)
	if err != nil {
		return nil, fmt.Errorf("scanning mail meta: %w", err)
	}
	defer iter.Close()

	cutoff := time.Now().Add(-minAge).Unix()
	var orphans []string
	for iter.Next() {
		guid := strings.TrimPrefix(string(iter.Key()), string(prefix))
		// Only direct mail-meta keys (guid has no further path separator).
		if guid == "" || strings.Contains(guid, "/") || referenced[guid] {
			continue
		}
		val, err := iter.Value()
		if err != nil {
			return nil, fmt.Errorf("reading mail meta: %w", err)
		}
		var meta bongov1.MailMeta
		if err := proto.Unmarshal(val, &meta); err != nil {
			continue
		}
		// Skip recent metadata: it may be a message mid-delivery whose mailbox
		// entry has not been written yet.
		if meta.ReceivedAt > cutoff {
			continue
		}
		orphans = append(orphans, guid)
	}
	return orphans, nil
}

// Expunge removes all messages with the Deleted flag from a mailbox.
// Returns the UIDs that were expunged.
func (ms *MailboxStore) Expunge(userID, mailbox string) ([]uint32, error) {
	msgs, err := ms.ListMessages(userID, mailbox)
	if err != nil {
		return nil, fmt.Errorf("listing for expunge: %w", err)
	}

	var expunged []uint32
	for _, msg := range msgs {
		if msg.Flags&FlagDeleted != 0 {
			expunged = append(expunged, msg.Uid)
		}
	}

	if len(expunged) == 0 {
		return nil, nil
	}

	cmd := &bongov1.RaftCommand{
		Op:  bongov1.Op_OP_PUT,
		Key: mailboxExpungeKey(userID, mailbox),
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return expunged, fmt.Errorf("expunging mailbox: %w", err)
	}
	return expunged, nil
}

// MaxExpungeUIDs bounds one ExpungeUIDs command.
const MaxExpungeUIDs = 1000

// ExpungeUIDs removes exactly the listed messages from a mailbox through the
// existing expunge command, whatever their flags. It never looks at
// \Deleted, so a message the user flagged and kept is safe. A uid that is not
// in the mailbox is ignored. At most MaxExpungeUIDs per call. The command has
// its own key, so a node on an earlier binary stores it as a literal key and
// removes nothing; upgrade every node before relying on it.
func (ms *MailboxStore) ExpungeUIDs(userID, mailbox string, uids []uint32) error {
	if len(uids) == 0 {
		return nil
	}
	if len(uids) > MaxExpungeUIDs {
		return fmt.Errorf("expunging %d messages at once, over %d", len(uids), MaxExpungeUIDs)
	}
	body, err := json.Marshal(mailboxExpungePayload{UIDs: uids})
	if err != nil {
		return fmt.Errorf("marshaling expunge payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxExpungeUIDsKey(userID, mailbox),
		Value: body,
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return fmt.Errorf("expunging messages: %w", err)
	}
	return nil
}

// sanitizeUTF8 replaces invalid UTF-8 bytes with the Unicode replacement
// character so protobuf marshaling never fails on email header data.
func sanitizeUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// SanitizeMailMeta ensures all string fields in a MailMeta contain valid UTF-8.
// Email headers may contain non-UTF-8 bytes (e.g. Latin-1, raw 8-bit data)
// which cause proto.Marshal to fail.
func SanitizeMailMeta(meta *bongov1.MailMeta) {
	meta.Subject = sanitizeUTF8(meta.Subject)
	meta.From = sanitizeUTF8(meta.From)
	meta.MessageId = sanitizeUTF8(meta.MessageId)
	meta.InReplyTo = sanitizeUTF8(meta.InReplyTo)
	meta.References = sanitizeUTF8(meta.References)
	meta.ReplyTo = sanitizeUTF8(meta.ReplyTo)
	meta.ListId = sanitizeUTF8(meta.ListId)
	meta.ListPost = sanitizeUTF8(meta.ListPost)
	for i, addr := range meta.To {
		meta.To[i] = sanitizeUTF8(addr)
	}
	for i, addr := range meta.Cc {
		meta.Cc[i] = sanitizeUTF8(addr)
	}
}

// StoreMailMeta writes a MailMeta record for a user via Raft.
func (ms *MailboxStore) StoreMailMeta(userID string, meta *bongov1.MailMeta) error {
	SanitizeMailMeta(meta)
	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return fmt.Errorf("marshaling mail meta: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   []byte(fmt.Sprintf("/user/%s/mail/%s", userID, meta.Guid)),
		Value: metaBytes,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}

// DeliverMessage writes a MailMeta record and appends it to a mailbox via one
// synthetic Raft command. Missing destination mailboxes are created on demand.
func (ms *MailboxStore) DeliverMessage(userID, mailbox string, meta *bongov1.MailMeta, flags uint32) (uint32, error) {
	cmd, err := buildMailboxDeliveryCommand(userID, mailbox, meta, flags)
	if err != nil {
		return 0, err
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return 0, fmt.Errorf("delivering mailbox message: %w", err)
	}
	mbMeta, err := ms.GetMailbox(userID, mailbox)
	if err != nil {
		return 0, fmt.Errorf("reloading mailbox after delivery: %w", err)
	}
	return mbMeta.UidNext - 1, nil
}

// AppendMessage appends a message to a mailbox and assigns a new UID.
// It is issued as one synthetic Raft command and applied at the FSM layer as a
// paired mailbox metadata update plus message write. Returns the assigned UID.
func (ms *MailboxStore) AppendMessage(userID, mailbox, mailGuid string, flags uint32, internalDate int64) (uint32, error) {
	msg := &bongov1.MailboxMessage{
		MailGuid:     mailGuid,
		Flags:        flags,
		InternalDate: internalDate,
	}
	msgBytes, err := proto.Marshal(msg)
	if err != nil {
		return 0, fmt.Errorf("marshaling mailbox append payload: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxAppendKey(userID, mailbox),
		Value: msgBytes,
	}
	if err := ms.applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return 0, fmt.Errorf("appending mailbox message: %w", err)
	}
	meta, err := ms.GetMailbox(userID, mailbox)
	if err != nil {
		return 0, fmt.Errorf("reloading mailbox after append: %w", err)
	}
	return meta.UidNext - 1, nil
}

// DeliverMail writes a MailMeta record and appends it to a mailbox via Raft.
//
// The 5s below bounds only how long Raft will wait to enqueue the entry, NOT
// how long this call can take — see cluster.ApplyCommand. Delivery latency is
// therefore governed by how fast FSM.Apply is, not by this value.
func DeliverMail(applier RaftApplier, userID, mailbox string, meta *bongov1.MailMeta, flags uint32) error {
	cmd, err := BuildDeliverMailCommand(userID, mailbox, meta, flags)
	if err != nil {
		return err
	}
	if err := applier.ApplyCommand(cmd, 5*time.Second); err != nil {
		return fmt.Errorf("delivering mailbox message: %w", err)
	}
	return nil
}

// BuildDeliverMailCommand builds the synthetic Raft command used for a single
// mailbox delivery.
func BuildDeliverMailCommand(userID, mailbox string, meta *bongov1.MailMeta, flags uint32) (*bongov1.RaftCommand, error) {
	return buildMailboxDeliveryCommand(userID, mailbox, meta, flags)
}

func buildMailboxDeliveryCommand(userID, mailbox string, meta *bongov1.MailMeta, flags uint32) (*bongov1.RaftCommand, error) {
	SanitizeMailMeta(meta)
	metaBytes, err := proto.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshaling mail meta: %w", err)
	}
	payload, err := json.Marshal(mailboxDeliveryPayload{
		Meta:  metaBytes,
		Flags: flags,
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling mailbox delivery payload: %w", err)
	}
	return &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxDeliverKey(userID, mailbox),
		Value: payload,
	}, nil
}

// WriteMessageTags updates the denormalised Tags field on a MailboxMessage via Raft.
func (ms *MailboxStore) WriteMessageTags(userID, mailbox string, uid uint32, tags []string) error {
	msg, err := ms.GetMessage(userID, mailbox, uid)
	if err != nil {
		return err
	}
	msg.Tags = tags
	return ms.writeMessage(userID, mailbox, uid, msg)
}

func (ms *MailboxStore) writeMessage(userID, mailbox string, uid uint32, msg *bongov1.MailboxMessage) error {
	msgBytes, err := proto.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshaling message: %w", err)
	}
	cmd := &bongov1.RaftCommand{
		Op:    bongov1.Op_OP_PUT,
		Key:   mailboxMsgKey(userID, mailbox, uid),
		Value: msgBytes,
	}
	return ms.applier.ApplyCommand(cmd, 5*time.Second)
}
