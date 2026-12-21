package tui

// maxLinkRunes bounds the link and token text boxes.
const maxLinkRunes = 400

// stageLink and stageToken are the two states of the GitHub link screen.
const (
	stageLink = iota
	stageToken
)
