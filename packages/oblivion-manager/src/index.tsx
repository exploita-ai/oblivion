// OpenTUI must not see its diagnostics variables. The JSX transform and the
// bundler may evaluate static imports before this one, so the manager is loaded
// only after they are gone.
import "./opentui-environment"
await import("./manager")
