import { Component, type ComponentChildren } from 'preact';
import { extractCompactStack, recordClientFault } from '../utils/clientDiagnostics';

interface ErrorBoundaryProps {
  children: ComponentChildren;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorSummary: string;
  errorStack: string;
}

/**
 * Top-level Preact error boundary preventing a single card render failure from
 * trapping the user on a blank page, while automatically reporting the scrubbed
 * stack trace into self-check diagnostics.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorSummary: '',
    errorStack: '',
  };

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    const msg = error instanceof Error ? error.message : String(error || '未知渲染错误');
    return {
      hasError: true,
      errorSummary: msg.slice(0, 160),
      errorStack: extractCompactStack(error),
    };
  }

  componentDidCatch(error: unknown, info: { componentStack?: string }): void {
    const msg = error instanceof Error ? error.message : String(error || '未知渲染错误');
    const stack = extractCompactStack(error);
    const comp = info && typeof info.componentStack === 'string'
      ? info.componentStack.split('\n').map((s) => s.trim()).filter(Boolean).slice(0, 2).join(' ')
      : '';
    const detail = [msg, stack ? `| ${stack}` : '', comp ? `| ${comp}` : ''].filter(Boolean).join(' ');
    recordClientFault('js_error', '管理端界面渲染异常', detail);
  }

  handleRecover = (): void => {
    this.setState({ hasError: false, errorSummary: '', errorStack: '' });
  };

  render() {
    if (this.state.hasError) {
      return (
        <main style={{ maxWidth: '720px', margin: '32px auto', padding: '0 16px' }}>
          <div class="card" id="adminErrorFallback" style={{ borderColor: 'var(--err)' }}>
            <h2 style={{ color: 'var(--err)' }}>管理端界面遇到异常</h2>
            <p style={{ color: 'var(--muted)', fontSize: '13px', margin: '8px 0 12px' }}>
              该渲染错误已自动脱敏并记录到「异常自检」诊断队列，恢复界面后可点击顶部「🩺 异常自检」查看或一键反馈。
            </p>
            <pre class="log-box" style={{ maxHeight: '140px', marginBottom: '12px' }}>
              {this.state.errorSummary}
              {this.state.errorStack ? `\n${this.state.errorStack}` : ''}
            </pre>
            <div class="row" style={{ gap: '8px' }}>
              <button type="button" class="primary" onClick={this.handleRecover}>
                尝试恢复界面
              </button>
              <button type="button" onClick={() => window.location.reload()}>
                刷新页面
              </button>
            </div>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
