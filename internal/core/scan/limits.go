package scan

import "encrypinv/internal/core/walk"

// DefaultWorkerCap caps the default number of parallel scan workers when
// Options.Workers is 0, shared with walk.DefaultWorkerCap.
const DefaultWorkerCap = walk.DefaultWorkerCap

// maxRestateLineGap bounds how many lines apart a restated observation can be
// from the earlier observation that absorbs it.
const maxRestateLineGap = 20

// maxCompositeReach bounds how far back a config-key looks for its literal.
const maxCompositeReach = 4000

// maxMentionNameLen bounds the byte length of a string or dependency name
// checked against the knowledge base as a mention.
const maxMentionNameLen = 128
