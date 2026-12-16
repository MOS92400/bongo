# Reporting spam

Bongo keeps a spam filter for each account and learns from what you tell it. You
can report a message from the web or from your mail client. Either way the same
thing happens: the message's words are counted as spam, or as not spam, in your
own filter. Nobody else's filter changes.

## From the web

Open the message and use the **Spam** button in its toolbar. The message moves to
Junk and is learned as spam. A message in Junk shows **Not spam** instead: it
moves back to the inbox and is learned as not spam. The same two actions are in
the right-click menu and the bulk toolbar of a message list (the bulk action
moves and scores messages but does not teach the filter).

## From a mail client

You do not need to do anything special. Use your client's Junk or Not Junk
button, or move the message yourself:

- Moving or copying a message **into Junk** (or a folder below it) reports it as
  spam.
- Moving or copying a message **out of Junk** into any folder except Trash (or
  below it) reports it as not spam. Moving it to Trash from Junk teaches nothing,
  because deleting a message is not a statement that you wanted it.
- Setting the `$Junk` keyword reports spam. Setting `$NotJunk` on a message in
  Junk reports not spam. Outside Junk, `$NotJunk` reports not spam only for a
  message that was learned as spam before. Removing a keyword teaches nothing,
  and setting both in one command is ignored.
- A client that "moves" with COPY, then marks the original deleted and expunges,
  is learned when the COPY happens. Expunging teaches nothing by itself.

## Limits and good to know

- A message is learned once for each direction. Moving a message and also
  flagging it, or reporting it in the web and then in your client, counts once.
  Reporting the opposite way changes your mind: the earlier lesson is undone.
- Reports from the web and from all your clients share one budget of 120 an hour.
  Past it the message still moves or is flagged, and the web tells you training
  was skipped; the report is not queued for later. A report that was already
  learned does not use any of the budget.
- Some clients flag mail as `$Junk` or `$NotJunk` on their own, using their own
  filter. Thunderbird and Apple Mail set `$NotJunk` on ordinary new mail, which
  is why `$NotJunk` outside Junk only corrects an earlier spam report. A `$Junk`
  set by a client's own filter teaches your filter, up to the hourly budget.
- Only your own mail in your own folders teaches your filter. Mail in a shared
  folder, and copying or moving between your folders and someone else's, never
  teaches anyone's filter, whichever direction and whatever rights you hold.
- A training problem never makes the move or flag fail. It is logged on the
  server, without the message.

## Teaching rspamd as well (operators)

If you run rspamd, set `learn_enabled = true` in the `antispam.rspamd` block and
point `learn_url` at the rspamd **controller** worker (port 11334 by default, not
the scanning port). Reports that taught the local filter are then also sent to
rspamd's `/learnspam` and `/learnham`, with `learn_password` as the controller
password. This is off by default, is not editable in the web admin, and a failure
there is logged and never fails the report. A busy rspamd cannot slow mail
clients: reports wait in a short queue and are dropped when it is full. See
`deploy/bongo.example.hcl`. An older Bongo refuses the new keys, so upgrade every
node first.
