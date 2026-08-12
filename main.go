package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage: onekvm-plugin-manager <command> [arguments]

commands:
  list
  catalog
  detail <id>
  status <id>
  validate <id> [version]
  activate <id> [version]
  enable <id>
  disable <id>
  start <id>
  stop <id>
  restart <id>
  service-action <id> <service> <start|stop|restart|enable|disable>
  configure <id>  (JSON request on stdin)
  refresh
  install <onekvm-extension-name>
  install-local  (IPK or IPKS on stdin)
  inspect-local-path <staged-path>
  install-local-path <staged-path>
  remove <onekvm-extension-name>
  purge <id>
  restore
  invoke <id> <method>  (JSON request on stdin)
  host
  host-dispatch  (internal JSON request on stdin)`

func main() {
	if err := runCLI(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "onekvm-plugin-manager: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	// The extension host must claim its D-Bus name without waiting for the
	// manager lock. A state-changing command holds that lock while notifying
	// the host; taking it here would deadlock D-Bus activation until the caller
	// times out. All state-changing commands migrate before acquiring their
	// operation lock, so the host only observes the committed layout.
	if args[0] != "host" && args[0] != "host-dispatch" {
		if err := withLock(migrateLegacyLayout); err != nil {
			return fmt.Errorf("migrate extension configuration: %w", err)
		}
	}
	m := newManager()
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return errors.New("list takes no arguments")
		}
		return m.list()
	case "catalog":
		if len(args) != 1 {
			return errors.New("catalog takes no arguments")
		}
		return m.catalog()
	case "detail":
		return oneID(args, m.detail)
	case "status":
		return oneID(args, m.status)
	case "validate":
		if len(args) < 2 || len(args) > 3 {
			return errors.New("validate requires <id> [version]")
		}
		return m.validate(args[1], optional(args, 2))
	case "activate":
		if len(args) < 2 || len(args) > 3 {
			return errors.New("activate requires <id> [version]")
		}
		return m.activate(args[1], optional(args, 2))
	case "enable":
		return oneID(args, m.enable)
	case "disable":
		return oneID(args, m.disable)
	case "start":
		return oneID(args, m.start)
	case "stop":
		return oneID(args, m.stop)
	case "restart":
		return oneID(args, m.restart)
	case "service-action":
		if len(args) != 4 {
			return errors.New("service-action requires <id> <service> <start|stop|restart|enable|disable>")
		}
		return m.serviceAction(args[1], args[2], args[3])
	case "configure":
		return oneID(args, m.configure)
	case "install":
		return oneID(args, m.install)
	case "refresh":
		if len(args) != 1 {
			return errors.New("refresh takes no arguments")
		}
		return m.refresh()
	case "install-local":
		if len(args) != 1 {
			return errors.New("install-local takes no arguments")
		}
		return m.installLocal()
	case "inspect-local-path":
		return oneID(args, m.inspectLocalPath)
	case "install-local-path":
		return oneID(args, m.installLocalPath)
	case "remove":
		return oneID(args, m.remove)
	case "purge":
		return oneID(args, m.purge)
	case "restore":
		if len(args) != 1 {
			return errors.New("restore takes no arguments")
		}
		return m.restore()
	case "invoke":
		if len(args) != 3 {
			return errors.New("invoke requires <id> <method>")
		}
		request, err := io.ReadAll(io.LimitReader(m.stdin, (1<<20)+1))
		if err != nil {
			return err
		}
		if len(request) > 1<<20 {
			return errors.New("public method request exceeds 1 MiB")
		}
		if len(request) == 0 {
			request = []byte(`null`)
		}
		if !json.Valid(request) {
			return errors.New("public method request is not valid JSON")
		}
		response, err := invokeExtensionMethod(args[1], args[2], request)
		if err != nil {
			return err
		}
		fmt.Fprintln(m.stdout, response)
		return nil
	case "host":
		if len(args) != 1 {
			return errors.New("host takes no arguments")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return runExtensionHost(ctx)
	case "host-dispatch":
		if len(args) != 1 {
			return errors.New("host-dispatch takes no arguments")
		}
		return dispatchExtensionHost(m.stdin, m.stdout)
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func oneID(args []string, fn func(string) error) error {
	if len(args) != 2 {
		return fmt.Errorf("%s requires one argument", args[0])
	}
	return fn(args[1])
}

func optional(args []string, index int) string {
	if len(args) > index {
		return args[index]
	}
	return ""
}
