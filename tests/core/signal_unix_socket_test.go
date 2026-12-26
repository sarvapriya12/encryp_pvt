package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestHTTPURLThroughAiohttpUnixSocketIsNotNetworkCleartext(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"unix.py":    "import aiohttp\nasync def check(path):\n    async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=path)) as client:\n        await client.get('http://machine/health')\n",
		"tcp.py":     "import aiohttp\nasync def check():\n    async with aiohttp.ClientSession() as client:\n        await client.get('http://api.github.com/health')\n",
		"rebound.py": "import aiohttp\nasync def check(path):\n    async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=path)) as client:\n        client = aiohttp.ClientSession()\n        await client.get('http://api.github.com/health')\n",
	})
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	unixSignal, tcpSignal, reboundSignal := false, false, false
	for _, f := range res.Document.Findings {
		if f.Rule != "signal-plaintext-http" {
			continue
		}
		switch f.File {
		case "unix.py":
			unixSignal = true
		case "tcp.py":
			tcpSignal = true
		case "rebound.py":
			reboundSignal = true
		}
	}
	if unixSignal || !tcpSignal || !reboundSignal {
		t.Fatalf("unix signal=%v, tcp signal=%v, rebound signal=%v; findings=%+v", unixSignal, tcpSignal, reboundSignal, res.Document.Findings)
	}
}
