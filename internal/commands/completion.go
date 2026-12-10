package commands

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"strings"
)

const completionUsage = `Usage: encryp-inv completion <shell>

Prints a completion script for bash, zsh, fish or powershell. It completes the
command names and falls back to file names.

  bash:        source <(encryp-inv completion bash)
  zsh:         source <(encryp-inv completion zsh)
  fish:        encryp-inv completion fish > ~/.config/fish/completions/encryp-inv.fish
  powershell:  encryp-inv completion powershell | Out-String | Invoke-Expression`

func completionCommand() Command {
	return Command{Name: "completion", Summary: "print a shell completion script", Usage: completionUsage, Run: runCompletion}
}

func runCompletion(_ context.Context, env *Env, args []string) error {
	fset := flag.NewFlagSet("completion", flag.ContinueOnError)
	pos, err := parse(fset, args, completionUsage, env.Stdout)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageErrorf("completion takes one shell: bash, zsh, fish or powershell")
	}
	names := []string{"help"}
	for _, c := range table() {
		names = append(names, c.Name)
	}
	slices.Sort(names)
	words := strings.Join(names, " ")
	var script string
	switch pos[0] {
	case "bash":
		script = `_encryp_inv() {
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W "` + words + `" -- "${COMP_WORDS[1]}"))
  fi
}
complete -o default -F _encryp_inv encryp-inv
`
	case "zsh":
		script = `#compdef encryp-inv
_encryp_inv() {
  if (( CURRENT == 2 )); then
    compadd ` + words + `
  else
    _files
  fi
}
compdef _encryp_inv encryp-inv
`
	case "fish":
		script = "complete -c encryp-inv -n __fish_use_subcommand -f -a '" + words + "'\n"
	case "powershell":
		script = `Register-ArgumentCompleter -Native -CommandName encryp-inv -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  if ($commandAst.CommandElements.Count -le 2) {
    '` + strings.Join(names, "','") + `' | Where-Object { $_ -like "$wordToComplete*" }
  }
}
`
	default:
		return usageErrorf("unknown shell %q: use bash, zsh, fish or powershell", pos[0])
	}
	_, err = fmt.Fprint(env.Stdout, script)
	return err
}
