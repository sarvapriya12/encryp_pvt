// Package registry names the reader of every language the scanner can read.
// It is the one place that imports the concrete readers, so the scan pipeline
// depends on the observe.Reader interface only.
package registry

import (
	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/batch"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/readers/component"
	"encrypinv/internal/core/readers/config"
	"encrypinv/internal/core/readers/cpp"
	"encrypinv/internal/core/readers/csharp"
	"encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/readers/java"
	"encrypinv/internal/core/readers/js"
	"encrypinv/internal/core/readers/jvmlike"
	"encrypinv/internal/core/readers/keystore"
	"encrypinv/internal/core/readers/lexical"
	"encrypinv/internal/core/readers/manifest"
	"encrypinv/internal/core/readers/pem"
	"encrypinv/internal/core/readers/php"
	"encrypinv/internal/core/readers/python"
	"encrypinv/internal/core/readers/ruby"
	"encrypinv/internal/core/readers/rust"
	"encrypinv/internal/core/readers/shell"
	"encrypinv/internal/core/readers/ts"
)

// Default returns the source, config, manifest and PEM readers. Every source
// language without a reader of its own gets the lexical reader.
func Default() observe.Readers {
	r := observe.Readers{
		golang.Lang:  golang.New(),
		"python":     python.New(),
		"java":       java.Reader{},
		"kotlin":     jvmlike.New(),
		"scala":      jvmlike.New(),
		"groovy":     jvmlike.New(),
		"c":          c.New(),
		"cpp":        cpp.New(),
		"javascript": js.New(),
		"typescript": ts.New(),
		"component":  component.New(),
		"html":       component.New(),
		"batch":      batch.New(),
		"rust":       rust.New(),
		"csharp":     csharp.New(),
		"php":        php.New(),
		"ruby":       ruby.New(),
		"config":     config.New(),
		shell.Lang:   shell.New(),
		"manifest":   manifest.New(),
		"pem":        pem.New(),
		"pkcs12":     keystore.New(),
		"jks":        keystore.New(),
		"jceks":      keystore.New(),
		"bks":        keystore.New(),
	}
	for _, id := range lang.SourceLanguages() {
		if r[id] == nil {
			r[id] = lexical.New()
		}
	}
	return r
}
