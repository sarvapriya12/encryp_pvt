package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/lexical"
)

func TestLexicalFallbackQualifiedCallsAndNearMisses(t *testing.T) {
	for _, tc := range []struct {
		lang, code string
		line       int
	}{
		{"lua", "-- math.random()\nlocal s = 'math.random()'\n--[[ math.random() ]]\nmath.random()", 4},
		{"kotlin", "// Crypto.hash()\n/* Crypto.hash() */\nval s = \"Crypto.hash()\"\nCrypto.hash(data)", 4},
		{"ruby", "# Crypto.hash()\ns = 'Crypto.hash()'\nCrypto.hash(data)", 3},
	} {
		obs, err := lexical.New().Read(context.Background(), observe.File{Path: "x", Lang: tc.lang, Content: []byte(tc.code)})
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) != 1 || obs[0].Line != tc.line || obs[0].MaxConfidence != "low" {
			t.Errorf("%s: observations = %+v", tc.lang, obs)
		}
	}
}
