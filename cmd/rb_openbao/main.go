// rb_openbao operates OpenBao on redborder managers.
package main

import (
	"context"
	"fmt"
	"os"
	"time"
)

var Version = "dev"

const usage = `usage: rb_openbao <command>

  init       initialise OpenBao on the first manager (run by the installer)
  show-key   show the unseal key once, confirm it was saved and delete it from this manager
  unseal     unseal this manager after a restart, or join a new manager to the cluster
  rotate --all | <name>...
             new random passwords in OpenBao and in the services that check them, on the whole cluster:
             redis, db_redborder, db_druid, db_radius, db_airflow, db_rep, webui_secret, s3_malware, s3;
             vrrp only by name (keepalived stops on all managers but one meanwhile)
  recover    the unseal key is lost while OpenBao is still unsealed: re-initialise with a new key and
             import every secret again; in a cluster the other managers are reset and join again
  setup      re-apply mounts, policies and generated passwords after an upgrade
  import     write secrets (a JSON object on stdin) into OpenBao; the unseal key may be the first line
  scan       search the disk for any secret value stored in OpenBao (exit 1 if found; prints paths, never values)
  version
`

func usageExit() {
	fmt.Fprint(os.Stderr, usage)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usageExit()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(ctx)
	case "show-key":
		err = cmdShowKey(ctx)
	case "unseal":
		err = cmdUnseal(ctx)
	case "rotate":
		err = cmdRotate(os.Args[2:])
	case "recover":
		err = cmdRecover(ctx)
	case "setup":
		err = cmdSetup(ctx)
	case "import":
		err = cmdImport(ctx)
	case "scan":
		err = cmdScan(ctx)
	case "internal":
		err = runInternal(ctx, os.Args[2:])
	case "version":
		fmt.Println(Version)
	default:
		usageExit()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rb_openbao:", err)
		os.Exit(1)
	}
}

// runInternal dispatches the steps other programs run over sudo or SSH.
func runInternal(ctx context.Context, args []string) error {
	if len(args) == 0 {
		usageExit()
	}
	step, args := args[0], args[1:]
	switch step {
	case "unseal-node":
		if len(args) != 1 {
			usageExit()
		}
		return unsealNode(ctx, args[0])
	case "key-peek", "key-confirm":
		return keyStep(ctx, step, args)
	case "import-seeds":
		return importCertSeeds(ctx)
	case "chef-server-secrets":
		return chefServerSecrets(ctx, args)
	case "recover-wipe":
		return recoverWipe()
	case "rotate-node":
		return rotateNode(ctx, args)
	}
	return fmt.Errorf("unknown internal step %q", step)
}
