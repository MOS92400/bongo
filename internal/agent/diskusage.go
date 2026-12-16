package agent

import (
	"context"
	"path/filepath"

	"github.com/bongo-project/bongo/internal/diskusage"
	"github.com/bongo-project/bongo/internal/observability"
	"github.com/bongo-project/bongo/internal/web/templates"
)

// The sampler's first delay and interval. They are variables only so the soak
// build (build tag soakhooks) can shorten them; a release keeps these values.
var (
	diskUsageFirst    = diskusage.FirstSampleDelay
	diskUsageInterval = diskusage.SampleInterval
)

// startDiskUsage starts the per-component disk sampler. It runs on every node
// that has storage, leader or not, because the disk it measures is local. The
// dashboard and /metrics read its cached snapshot and never walk anything.
func (a *Agent) startDiskUsage(ctx context.Context) {
	if a.Store == nil && a.Blobs == nil {
		return
	}
	src := diskusage.Sources{
		SQLiteDir: filepath.Join(a.dataDir, "metadata"),
		SearchDir: filepath.Join(a.dataDir, "search"),
		SpoolDir:  filepath.Join(a.dataDir, "spool"),
		Publish:   publishDiskUsage,
	}
	if a.Store != nil {
		src.PebbleTotal = a.Store.DiskSpaceUsage
	}
	if a.Raft != nil && a.Raft.Store != nil {
		src.RaftLog = a.Raft.Store.EstimateDiskUsage
		src.RaftEntries = func() (uint64, bool) {
			n, err := a.Raft.Store.EntryCount()
			return n, err == nil
		}
	}
	// Dev keeps snapshots in memory, so only a server has a directory.
	if a.Config != nil && a.Config.Server.Role == "server" {
		src.SnapshotsDir = filepath.Join(a.dataDir, "raft-snapshots")
	}
	if a.Blobs != nil {
		src.Blobs = a.Blobs.Stats
	}
	sampler := diskusage.New(src, a.logger)
	a.diskUsage = sampler
	sampleCtx, cancel := context.WithCancel(ctx)
	a.diskUsageCancel = cancel
	a.goWorker("disk-usage", func() {
		sampler.Run(sampleCtx, diskUsageFirst, diskUsageInterval)
	})
}

// diskUsageSnapshot returns the last sample for the admin dashboard.
func (a *Agent) diskUsageSnapshot() (diskusage.Snapshot, bool) {
	if a.diskUsage == nil {
		return diskusage.Snapshot{}, false
	}
	return a.diskUsage.Latest()
}

func publishDiskUsage(s diskusage.Snapshot) {
	m := map[string]int64{
		"pebble":         s.Pebble,
		"raft_log":       s.RaftLog,
		"raft_snapshots": s.RaftSnapshots,
		"sqlite":         s.SQLite,
		"search":         s.Search,
		"spool":          s.Spool,
	}
	if s.BlobsKnown {
		m["blobs"] = s.Blobs
	}
	observability.PublishDiskUsage(m, s.RaftLogEntries, s.SampledAt)
}

// searchIndexLag is the FSM indexer's lag for the admin dashboard; false on a
// node without an FSM (edge and agent roles).
func (a *Agent) searchIndexLag() (templates.IndexLagView, bool) {
	if a.Raft == nil || a.Raft.FSM == nil {
		return templates.IndexLagView{}, false
	}
	lag := a.Raft.FSM.IndexLag()
	return templates.IndexLagView{Pending: lag.Pending, Oldest: lag.Oldest, CatchupUsers: lag.CatchupUsers}, true
}
