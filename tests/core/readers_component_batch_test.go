package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/batch"
	"encrypinv/internal/core/readers/component"
)

func TestComponentReaderScriptPositionsAndNearMisses(t *testing.T) {
	src := "<!-- <script>fake()</script> -->\n<div>fake()</div>\n<script lang=\"ts\">\nimport { createHash } from 'crypto';\ncreateHash('sha256')\n</script>\n"
	got, err := observe.Checked(component.New()).Read(context.Background(), observe.File{Path: "Widget.svelte", Lang: "component", Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range got {
		if o.Kind == observe.KindCall && o.Line == 5 {
			found = true
		}
		if o.Kind == observe.KindCall && o.Line < 4 {
			t.Fatalf("markup/comment became a call: %+v", o)
		}
	}
	if !found {
		t.Fatalf("script call missing: %+v", got)
	}
}

func TestBatchReaderRandomExpansionAndNearMisses(t *testing.T) {
	src := "REM %RANDOM%\n:: !RANDOM!\nSET /A INDEX=!RANDOM! %% 62\nSET x=%%RANDOM%%\n"
	got, err := observe.Checked(batch.New()).Read(context.Background(), observe.File{Path: "start.cmd", Lang: "batch", Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Line != 3 || got[0].Symbol != "cmd.RANDOM" {
		t.Fatalf("unexpected observations: %+v", got)
	}
}
