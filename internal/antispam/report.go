package antispam

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"google.golang.org/protobuf/proto"

	"github.com/bongo-project/bongo/internal/mimesafe"
	"github.com/bongo-project/bongo/internal/store"
	bongov1 "github.com/bongo-project/bongo/proto/bongo/v1"
)

// Outcome says what a spam report did.
type Outcome int

const (
	// OutcomeTrained: the message was trained as reported.
	OutcomeTrained Outcome = iota
	// OutcomeAlreadyTrained: the message already carries this category, so
	// nothing was spent and nothing was written.
	OutcomeAlreadyTrained
	// OutcomeRateLimited: the user's training budget is spent; nothing was
	// written.
	OutcomeRateLimited
)

// Limiter is the per-user training budget. *mail.RateLimiter satisfies it.
type Limiter interface {
	Allow(key string) bool
}

// Reporter is the one place a spam or not-spam report becomes Bayes training,
// whether it comes from the web UI or from a mail client over IMAP. Both paths
// share one Reporter, and so one limiter: two budgets would double the rate.
//
// Training is always the acting user's own: the mail key, the marker and the
// limiter key all come from userID, never from a message owner the caller
// supplies, so a guid the user does not hold is simply not found.
type Reporter struct {
	pebble  PebbleGetter
	blobs   *store.BlobStore
	bayes   *BayesFilter
	limiter Limiter
	learner *Learner
}

// NewReporter creates a Reporter. A nil limiter means no limit and a nil
// learner means nothing is sent to rspamd.
func NewReporter(pebble PebbleGetter, blobs *store.BlobStore, bayes *BayesFilter, limiter Limiter, learner *Learner) *Reporter {
	return &Reporter{pebble: pebble, blobs: blobs, bayes: bayes, limiter: limiter, learner: learner}
}

// Report trains userID's message guid as spam or ham with the single
// /__bayes_train__/ command. In order: load the user's own mail record; return
// OutcomeAlreadyTrained, without spending a limiter token, if the per-message
// marker already holds this category; take a token; tokenise and train. Every
// failure is returned, because training that silently did nothing would leave
// the filter diverging from what the user was told.
//
// The marker read is a pre-check only. The FSM applies the same rule, so two
// reports racing each other cost at worst one extra token.
func (r *Reporter) Report(ctx context.Context, userID, guid string, isSpam bool) (Outcome, error) {
	if r == nil || r.bayes == nil {
		return OutcomeAlreadyTrained, errors.New("spam reporting is not configured")
	}
	if userID == "" || guid == "" {
		return OutcomeAlreadyTrained, errors.New("spam report needs a user and a message")
	}
	if err := ctx.Err(); err != nil {
		return OutcomeAlreadyTrained, err
	}

	data, err := r.pebble.Get([]byte("/user/" + userID + "/mail/" + guid))
	if err != nil {
		return OutcomeAlreadyTrained, fmt.Errorf("mail metadata for %s not found: %w", guid, err)
	}
	var meta bongov1.MailMeta
	if err := proto.Unmarshal(data, &meta); err != nil || meta.RawMessage == nil {
		return OutcomeAlreadyTrained, fmt.Errorf("mail metadata for %s not found", guid)
	}

	category := store.BayesHam
	if isSpam {
		category = store.BayesSpam
	}
	if marker, err := r.pebble.Get(store.BayesMessageKey(userID, guid)); err == nil && string(marker) == category {
		return OutcomeAlreadyTrained, nil
	}

	if r.limiter != nil && !r.limiter.Allow(userID) {
		return OutcomeRateLimited, nil
	}

	raw, err := store.RawMessageBytes(r.blobs, &meta)
	if err != nil {
		return OutcomeAlreadyTrained, fmt.Errorf("reading message body: %w", err)
	}
	env, _, err := mimesafe.ReadEnvelope(raw)
	if err != nil {
		return OutcomeAlreadyTrained, fmt.Errorf("parsing message: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return OutcomeAlreadyTrained, err
	}

	// Tokenize bounds the subject, body and token count itself.
	tokens := Tokenize(env.GetHeader("Subject"), env.Text)
	if err := r.bayes.Train(userID, guid, tokens, isSpam); err != nil {
		return OutcomeAlreadyTrained, fmt.Errorf("training: %w", err)
	}

	// Only a report that changed the filter reaches rspamd, and only after
	// the limiter let it through, so a client cannot flood rspamd through us.
	r.learner.Enqueue(raw, isSpam)
	return OutcomeTrained, nil
}

// TrainedAs returns the category userID's message guid is currently trained
// as (store.BayesSpam or store.BayesHam), or "" when it is not trained or the
// marker cannot be read.
func (r *Reporter) TrainedAs(userID, guid string) string {
	if r == nil || r.pebble == nil || userID == "" || guid == "" {
		return ""
	}
	marker, err := r.pebble.Get(store.BayesMessageKey(userID, guid))
	if err != nil {
		return ""
	}
	return string(marker)
}

// LogOutcome logs a report that did not train, with identifiers only: never a
// subject, a body or a credential.
func LogOutcome(logger *slog.Logger, prefix, userID, guid string, isSpam bool, out Outcome, err error) {
	switch {
	case err != nil:
		logger.Warn(prefix+": spam report failed", "user", userID, "guid", guid, "spam", isSpam, "error", err)
	case out == OutcomeRateLimited:
		logger.Warn(prefix+": bayes training rate limit reached, skipping training", "user", userID, "guid", guid, "spam", isSpam)
	}
}
