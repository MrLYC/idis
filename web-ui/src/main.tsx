import { render } from 'preact';
import './styles.css';
import { App } from './App';
import { installClientDiagnostics } from './utils/clientDiagnostics';

installClientDiagnostics();

const root = document.getElementById('app');
if (root) {
  render(<App />, root);
}
