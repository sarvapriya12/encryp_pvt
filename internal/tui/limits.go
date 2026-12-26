package tui

import "time"

// maxLinkRunes bounds the link and token text boxes.
const maxLinkRunes = 400

// stageLink and stageToken are the two states of the GitHub link screen.
const (
	stageLink = iota
	stageToken
)

// noticeGrace bounds how long showing one notification may take.
const noticeGrace = 20 * time.Second
