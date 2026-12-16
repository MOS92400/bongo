package antispam

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	// learnQueueSize bounds the reports waiting for rspamd. A full queue drops
	// the report: a mail client must never wait on rspamd.
	learnQueueSize = 64
	// learnTimeout bounds one HTTP call to the rspamd controller.
	learnTimeout = 10 * time.Second
	// maxLearnBytes keeps a huge message from sitting in the queue.
	maxLearnBytes = 4 << 20
)

type learnJob struct {
	raw  []byte
	spam bool
}

// Learner sends reported messages to rspamd's controller endpoints
// (/learnspam, /learnham) from one worker goroutine behind a bounded queue.
// A failure is logged and dropped. Enqueue never blocks.
type Learner struct {
	baseURL  string
	password string
	client   *http.Client
	logger   *slog.Logger
	queue    chan learnJob
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewLearner starts the worker. baseURL is the rspamd controller worker (not
// the scanning worker); password is its controller password and is never
// logged. Call Close on shutdown.
func NewLearner(baseURL, password string, logger *slog.Logger) *Learner {
	ctx, cancel := context.WithCancel(context.Background())
	l := &Learner{
		baseURL:  baseURL,
		password: password,
		client: &http.Client{
			Timeout: learnTimeout,
			// Never follow a redirect: the Password header would go with it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		logger: logger,
		queue:  make(chan learnJob, learnQueueSize),
		ctx:    ctx,
		cancel: cancel,
	}
	l.wg.Add(1)
	go l.run()
	return l
}

// Enqueue queues a report without blocking. It is safe on a nil Learner.
func (l *Learner) Enqueue(raw []byte, spam bool) {
	if l == nil {
		return
	}
	if len(raw) > maxLearnBytes {
		l.logger.Warn("antispam/rspamd: learn skipped, message too large", "size", len(raw), "spam", spam)
		return
	}
	select {
	case l.queue <- learnJob{raw: raw, spam: spam}:
	default:
		l.logger.Warn("antispam/rspamd: learn queue full, report dropped", "spam", spam)
	}
}

// Close stops the worker and waits for it. Queued reports are dropped.
func (l *Learner) Close() {
	if l == nil {
		return
	}
	l.cancel()
	l.wg.Wait()
}

func (l *Learner) run() {
	defer l.wg.Done()
	for {
		select {
		case <-l.ctx.Done():
			return
		case job := <-l.queue:
			l.send(job)
		}
	}
}

func (l *Learner) send(job learnJob) {
	path := "/learnham"
	if job.spam {
		path = "/learnspam"
	}
	req, err := http.NewRequestWithContext(l.ctx, http.MethodPost, l.baseURL+path, bytes.NewReader(job.raw))
	if err != nil {
		l.logger.Warn("antispam/rspamd: learn request failed", "spam", job.spam, "error", err)
		return
	}
	req.Header.Set("Content-Type", "message/rfc822")
	if l.password != "" {
		req.Header.Set("Password", l.password)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		l.logger.Warn("antispam/rspamd: learn failed", "spam", job.spam, "error", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		l.logger.Warn("antispam/rspamd: learn refused", "spam", job.spam, "status", resp.StatusCode)
	}
}
