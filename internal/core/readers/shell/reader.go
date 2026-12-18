// Package shell reads shell scripts and Dockerfiles as command observations.
// It splits quotes, comments, continuations and here-documents without running
// code. A preceding simple program-path assignment may resolve the executable
// basename; other shell expansions remain unresolved.
package shell

import (
	"context"
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
)

// Lang is the language of the observations and of the bindings for them.
const Lang = "shell"

type Reader struct {
	data readerdata.Data
}

func New() observe.Reader { return Reader{} }

// WithData returns a copy of the reader configured with knowledge-sourced tables.
func (r Reader) WithData(d readerdata.Data) observe.Reader {
	r.data = d
	return r
}

type word struct {
	text      string
	line, col int
	variable  bool // contains an expansion
}

func (r Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	f.Lang = Lang
	var out []observe.Observation
	aliases := map[string]string{}
	for _, cmd := range commands(f.Content) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rememberProgramAlias(cmd, aliases)
		out = append(out, read(f, cmd, aliases, r.data)...)
	}
	observe.Sort(out)
	return out, nil
}

// commands splits the text into simple commands.
func commands(src []byte) [][]word {
	var (
		out        [][]word
		cur        []word
		b          []byte
		w          word
		started    bool
		quote      byte
		heredocs   []string
		line, col  = 1, 1
		continuing bool
	)
	endWord := func() {
		if started && len(cur) < maxWords {
			w.text = observe.Sanitize(string(b))
			cur = append(cur, w)
		}
		b, started = b[:0], false
	}
	endCommand := func() {
		endWord()
		if len(cur) > 0 {
			out = append(out, cur)
			cur = nil
		}
	}
	add := func(c byte) {
		if !started {
			started, w = true, word{line: line, col: col}
		}
		b = append(b, c)
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		if c == '\r' {
			continue
		}
		if quote != 0 {
			switch {
			case c == quote:
				quote = 0
			case c == '\\' && quote == '"' && i+1 < len(src) && src[i+1] != '\n':
				i++
				col++
				add(src[i])
			default:
				if c == '$' && quote == '"' {
					add(c)
					w.variable = true
				} else {
					add(c)
				}
			}
		} else {
			switch c {
			case '\'', '"':
				if !started {
					started, w = true, word{line: line, col: col}
				}
				quote = c
			case '\\':
				next := i + 1
				if next < len(src) && src[next] == '\r' {
					next++
				}
				if next < len(src) && src[next] == '\n' {
					i, continuing = next, true
					endWord()
					line, col = line+1, 1
					continue
				}
				if i+1 < len(src) {
					i++
					col++
					add(src[i])
				}
			case ' ', '\t':
				endWord()
			case '#':
				if started {
					add(c)
					break
				}
				for i+1 < len(src) && src[i+1] != '\n' {
					i++
				}
				// a comment line inside a continued Dockerfile command is dropped
				// without ending the command
				if continuing && len(cur) > 0 && i+1 < len(src) {
					i++
					line, col = line+1, 1
					continue
				}
			case '\n':
				endCommand()
				continuing = false
				if len(heredocs) > 0 {
					skipped := skipHeredocs(src, i+1, heredocs)
					heredocs = nil
					for ; i+1 < skipped; i++ {
						if src[i+1] == '\n' {
							line++
						}
					}
					line, col = line+1, 1
					continue
				}
			case ';', '|', '&', '(', ')', '`':
				endCommand()
			case '<':
				if i+1 < len(src) && src[i+1] == '<' && (i+2 >= len(src) || src[i+2] != '<') {
					if d, n := heredocWord(src[i+2:]); d != "" {
						heredocs = append(heredocs, d)
						endWord()
						i += 1 + n
						col += 2 + n
						continue
					}
				}
				endWord()
			case '>':
				endWord()
			case '$':
				if i+1 < len(src) && src[i+1] == '(' {
					add(c)
					w.variable = true
					endCommand()
					i++
					col++
				} else {
					add(c)
					w.variable = true
				}
			default:
				add(c)
			}
		}
		if c == '\n' {
			line, col = line+1, 1
		} else {
			col++
		}
	}
	endCommand()
	return out
}

// heredocWord reads the delimiter after "<<" and how many bytes it took.
func heredocWord(s []byte) (string, int) {
	i := 0
	for i < len(s) && (s[i] == '-' || s[i] == ' ' || s[i] == '\t' || s[i] == '\'' || s[i] == '"' || s[i] == '\\') {
		i++
	}
	start := i
	for i < len(s) && (s[i] == '_' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= 'a' && s[i] <= 'z' || i > start && s[i] >= '0' && s[i] <= '9') {
		i++
	}
	if i == start {
		return "", 0
	}
	d := string(s[start:i])
	if i < len(s) && (s[i] == '\'' || s[i] == '"') {
		i++
	}
	return d, i
}

// skipHeredocs returns the offset of the newline that ends the last delimiter
// line, or the end of the text.
func skipHeredocs(src []byte, from int, delims []string) int {
	for _, d := range delims {
		for from < len(src) {
			end := from
			for end < len(src) && src[end] != '\n' {
				end++
			}
			done := strings.TrimSpace(string(src[from:end])) == d
			from = end + 1
			if done {
				break
			}
		}
	}
	if from > len(src) {
		return len(src)
	}
	return from - 1
}

// prefixes are words that precede the command that is really run.
var prefixes = map[string]bool{
	"sudo": true, "exec": true, "time": true, "nohup": true, "env": true, "command": true, "xargs": true,
	"RUN": true, "CMD": true, "ENTRYPOINT": true, "HEALTHCHECK": true,
	"then": true, "do": true, "else": true, "elif": true, "if": true, "while": true, "until": true, "!": true, "{": true,
}

// program returns the name of the command and its arguments.
func program(cmd []word) (string, word, []word) {
	for i := 0; i < len(cmd); i++ {
		t := cmd[i].text
		if prefixes[t] || (i > 0 && strings.HasPrefix(t, "-")) {
			continue
		}
		if eq := strings.IndexByte(t, '='); eq > 0 && !strings.ContainsAny(t[:eq], "/$-. ") {
			continue
		}
		switch t {
		case "$OPENSSL", "${OPENSSL}", "$(OPENSSL)", "$openssl", "${openssl}":
			return "openssl", cmd[i], cmd[i+1:]
		}
		return t[strings.LastIndexByte(t, '/')+1:], cmd[i], cmd[i+1:]
	}
	return "", word{}, nil
}

func arg(w word) observe.Arg {
	if w.variable {
		return observe.Arg{Kind: observe.ArgIdentifier, Value: w.text}
	}
	lit := observe.LitString
	if isNumber(w.text) {
		lit = observe.LitNumber
	}
	return observe.Arg{Kind: observe.ArgLiteral, LitType: lit, Value: w.text}
}

func isNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type emitter struct {
	f    observe.File
	raw  string
	data readerdata.Data
	out  []observe.Observation
}

func (e *emitter) call(symbol string, at word, args ...word) {
	obsArgs := make([]observe.Arg, 0, len(args))
	for _, a := range args {
		obsArgs = append(obsArgs, arg(a))
	}
	e.callArgs(symbol, at, obsArgs)
}

func (e *emitter) callArgs(symbol string, at word, args []observe.Arg) {
	o := e.f.New(observe.KindCall, at.line, at.col)
	o.Symbol = symbol
	o.Raw = observe.ClipRaw(e.raw)
	o.Args = args
	e.out = append(e.out, o)
}

func pairArgs(sym string, words []word, data readerdata.Data) []observe.Arg {
	if len(words) == 0 {
		return nil
	}
	args := make([]observe.Arg, 0, len(words))
	endOpts := false
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !endOpts && w.text == "--" {
			endOpts = true
			a := arg(w)
			a.Line = w.line
			args = append(args, a)
			continue
		}
		if !endOpts && strings.HasPrefix(w.text, "-") {
			if flag, val, ok := strings.Cut(w.text, "="); ok && strings.TrimLeft(flag, "-") != "" {
				a := arg(part(w, len(flag)+1, val))
				a.Name = flag
				a.Line = w.line
				args = append(args, a)
				continue
			}
			if data.HasOption(sym, w.text) {
				if i+1 < len(words) {
					a := arg(words[i+1])
					a.Name = w.text
					a.Line = words[i+1].line
					args = append(args, a)
					i++
				} else {
					args = append(args, observe.Arg{Kind: observe.ArgUnknown, Name: w.text, Line: w.line})
				}
				continue
			}
		}
		a := arg(w)
		a.Line = w.line
		args = append(args, a)
	}
	return args
}

func read(f observe.File, cmd []word, aliases map[string]string, data readerdata.Data) []observe.Observation {
	name, at, rest := program(cmd)
	if strings.HasPrefix(name, "$") {
		name = aliases[strings.Trim(name, "${}")]
	}
	if name == "" {
		return nil
	}
	if name != "openssl" && name != "ssh-keygen" && name != "sha256sum" {
		// Emit ordinary commands without assigning them security meaning. A
		// binding may describe a particular program/subcommand and guard its
		// argument shape; unbound commands remain silent.
		e := &emitter{f: f, raw: observe.ClipRaw(name), data: data}
		sym := name
		argWords := rest
		if len(rest) > 0 && shellCommandName(rest[0].text) {
			sym = name + "." + rest[0].text
			argWords = rest[1:]
		}
		e.callArgs(sym, at, pairArgs(sym, argWords, data))
		return e.out
	}
	parts := []string{name}
	for _, w := range rest {
		parts = append(parts, w.text)
	}
	e := &emitter{f: f, raw: strings.Join(parts, " "), data: data}
	if name == "sha256sum" {
		symbol := "sha256sum.hash"
		for _, w := range rest {
			if w.text == "-c" || w.text == "--check" {
				symbol = "sha256sum.check"
				break
			}
		}
		e.call(symbol, at)
	} else if name == "ssh-keygen" {
		e.sshKeygen(rest)
	} else if len(rest) > 0 {
		e.openssl(rest[0], rest[1:], at)
	}
	return e.out
}

func shellCommandName(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// Track only simple, preceding assignments whose final path segment is
// statically known. A conflicting rebind invalidates the alias.
func rememberProgramAlias(cmd []word, aliases map[string]string) {
	if len(cmd) != 1 {
		return
	}
	name, value, ok := strings.Cut(cmd[0].text, "=")
	if !ok || !shellCommandName(name) {
		return
	}
	base := value[strings.LastIndexByte(value, '/')+1:]
	if !shellCommandName(base) {
		base = ""
	}
	if old, seen := aliases[name]; seen && old != base {
		aliases[name] = ""
		return
	}
	aliases[name] = base
}

func (e *emitter) sshKeygen(args []word) {
	var typ, bits []word
	for i := 0; i+1 < len(args); i++ {
		switch args[i].text {
		case "-t":
			typ = args[i+1 : i+2]
		case "-b":
			bits = args[i+1 : i+2]
		}
	}
	if typ != nil {
		e.call("ssh-keygen", typ[0], append(typ, bits...)...)
	}
}

// part returns the piece of a word after cut characters.
func part(w word, from int, text string) word {
	return word{text: text, line: w.line, col: w.col + from, variable: strings.ContainsRune(text, '$')}
}

// valued are the options whose next word is a value that is not cryptography.
var valued = map[string]bool{
	"-in": true, "-out": true, "-key": true, "-keyout": true, "-inkey": true, "-subj": true, "-days": true, "-config": true,
	"-passin": true, "-passout": true, "-pass": true, "-k": true, "-kfile": true, "-K": true, "-iv": true, "-S": true,
	"-CA": true, "-CAkey": true, "-extfile": true, "-extensions": true, "-connect": true, "-servername": true, "-rand": true,
	"-writerand": true, "-engine": true, "-provider": true, "-outform": true, "-inform": true, "-addext": true, "-set_serial": true,
	"-signature": true, "-sign": true, "-verify": true, "-prverify": true, "-CAfile": true, "-CApath": true, "-primes": true,
}

func (e *emitter) openssl(sub word, args []word, at word) {
	switch sub.text {
	case "speed", "version", "help", "list", "rand", "errstr", "prime":
		return
	}
	lower := strings.ToLower(sub.text)
	if e.data.IsDigest(lower) {
		e.call("openssl.digest", sub, part(sub, 0, lower))
	}
	if e.data.IsCipher(lower) {
		e.call("openssl.cipher", sub, part(sub, 0, lower))
	}
	var (
		bits     []word
		newkey   word
		algo     word
		haveNew  bool
		haveAlgo bool
		reading  bool
		last     word
	)
	for i := 0; i < len(args); i++ {
		w := args[i]
		t := w.text
		var next word
		has := i+1 < len(args)
		if has {
			next = args[i+1]
		}
		switch {
		case t == "-newkey" && has:
			newkey, haveNew = next, true
			i++
		case t == "-algorithm" && has:
			algo, haveAlgo = next, true
			i++
		case t == "-pkeyopt" && has:
			k, v, ok := strings.Cut(next.text, ":")
			if ok {
				switch k {
				case "rsa_keygen_bits", "dsa_paramgen_bits", "dh_paramgen_prime_len":
					bits = []word{part(next, len(k)+1, v)}
				case "ec_paramgen_curve":
					e.call("openssl.curve", next, part(next, len(k)+1, v))
				case "group", "dh_param":
					e.call("openssl.groups", next, part(next, len(k)+1, v))
				}
			}
			i++
		case t == "-name" && has && sub.text == "ecparam":
			e.call("openssl.curve", next, next)
			i++
		case (t == "-curves" || t == "-groups" || t == "-named_curve") && has:
			var items []word
			for _, g := range strings.Split(next.text, ":") {
				items = append(items, part(next, 0, g))
			}
			e.call("openssl.groups", next, items...)
			i++
		case (t == "-cipher" || t == "-ciphersuites") && has:
			var items []word
			for _, c := range strings.Split(next.text, ":") {
				items = append(items, part(next, 0, c))
			}
			e.call("openssl.cipher-list", next, items...)
			i++
		case (t == "-md" || t == "-digest" || t == "-macalg") && has:
			e.call("openssl.digest", next, next)
			i++
		case (t == "-v2" || t == "-ciphername") && has:
			e.call("openssl.cipher", next, next)
			i++
		case t == "-iter" && has:
			e.call("openssl.pbkdf2", w, next)
			i++
		case valued[t] && has:
			reading = reading || t == "-in"
			i++
		case strings.HasPrefix(t, "-") && (sub.text == "s_client" || sub.text == "s_server" || sub.text == "ciphers"):
			if proto, ok := e.data.Protocol(t); ok {
				e.call("openssl.protocol", w, part(w, 0, proto))
			} else if e.data.IsDigest(t[1:]) {
				e.call("openssl.digest", w, part(w, 1, t[1:]))
			} else if e.data.IsCipher(t[1:]) {
				e.call("openssl.cipher", w, part(w, 1, t[1:]))
			}
		case strings.HasPrefix(t, "-") && e.data.IsDigest(t[1:]):
			e.call("openssl.digest", w, part(w, 1, t[1:]))
		case strings.HasPrefix(t, "-") && e.data.IsCipher(t[1:]):
			e.call("openssl.cipher", w, part(w, 1, t[1:]))
		case !strings.HasPrefix(t, "-"):
			last = w
		}
	}
	switch sub.text {
	case "genrsa", "dhparam", "dsaparam":
		if reading {
			return // it reads existing parameters
		}
		var size []word
		if last.text != "" && (isNumber(last.text) || last.variable) {
			size = []word{last}
		}
		e.call("openssl."+sub.text, at, size...)
	case "genpkey":
		if haveAlgo {
			e.call("openssl.genpkey", algo, append([]word{algo}, bits...)...)
		}
	}
	if haveNew {
		alg, size, ok := strings.Cut(newkey.text, ":")
		items := []word{part(newkey, 0, alg)}
		switch {
		case ok && isNumber(size):
			items = append(items, part(newkey, len(alg)+1, size))
		case ok && strings.Contains(size, "$"):
			items = append(items, part(newkey, len(alg)+1, size))
		case !ok:
			items = append(items, bits...)
		}
		if alg != "param" {
			e.call("openssl.newkey", newkey, items...)
		}
	}
}
