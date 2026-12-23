package notify

import "time"

const (
	// titleRunes and bodyRunes bound what a notification shows.
	titleRunes = 64
	bodyRunes  = 200
	// helperTimeout bounds the helper program that shows the notification.
	helperTimeout = 15 * time.Second
)
