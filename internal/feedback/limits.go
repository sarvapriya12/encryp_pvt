package feedback

import "time"

// RequestTimeout bounds one whole feedback request, including reading the reply.
const RequestTimeout = 15 * time.Second

// MaxCommentRunes is the longest comment, counted in Unicode code points.
const MaxCommentRunes = 1000

// MaxPoWBits caps the proof-of-work difficulty the client is willing to solve.
const MaxPoWBits = 26
