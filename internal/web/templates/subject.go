package templates

import "context"

// subjectText is the subject shown in a message list: the stored subject, or
// the localised "no subject" label when the message has none.
func subjectText(ctx context.Context, subject string) string {
	if subject == "" {
		return t(ctx, "quarantine.noSubject")
	}
	return subject
}

// senderText is the sender shown in a message list: the stored From, or the
// localised "no sender" label when the message states none.
func senderText(ctx context.Context, from string) string {
	if from == "" {
		return t(ctx, "mail.noSender")
	}
	return from
}
