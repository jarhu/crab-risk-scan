import { Component, type ErrorInfo, type ReactNode } from "react";

/**
 * Show a recovery page instead of a blank screen when rendering throws. The link reloads the dashboard
 * rather than the current URL, which may be what failed.
 */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  componentDidCatch(error: unknown, info: ErrorInfo): void {
    // Development aid only; the message names the failing component, not API data.
    console.error("WebUI render error", error, info.componentStack);
  }

  render(): ReactNode {
    if (!this.state.failed) return this.props.children;
    return (
      <main className="login" id="main">
        <div className="card login-card" role="alert">
          <h1>Something went wrong</h1>
          <p>This page could not be shown.</p>
          <p>
            <a className="btn btn-primary" href="/">
              Go to the dashboard
            </a>
          </p>
        </div>
      </main>
    );
  }
}
