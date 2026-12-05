package cli

import "testing"

func TestRootHelperHasOnlyTypedApplyAndHiddenBackupEncryption(t *testing.T) {
	root := NewRootHelperCommand()
	if !root.CompletionOptions.DisableDefaultCmd {
		t.Fatal("root helper completion command is enabled")
	}
	commands := root.Commands()
	if len(commands) != 2 || commands[0].Name() != "apply" || commands[0].Hidden ||
		commands[1].Name() != "postgres-backup-encrypt" || !commands[1].Hidden {
		t.Fatalf("unexpected root helper commands: %#v", commands)
	}
	for _, cmd := range commands {
		if cmd.Args == nil || cmd.Args(cmd, []string{"extra", "argument"}) == nil {
			t.Fatalf("root helper %s does not reject extra arguments", cmd.Name())
		}
	}
}
