import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './contexts/AuthContext';
import { ThemeProvider } from './contexts/ThemeContext';
import ErrorBoundary from './components/ErrorBoundary';
import ProtectedRoute from './components/ProtectedRoute';
import Layout from './components/Layout';
import Login from './pages/Login';
import Register from './pages/Register';
import Dashboard from './pages/Dashboard';
import NetworkMonitor from './pages/NetworkMonitor';
import EndpointSecurity from './pages/EndpointSecurity';
import EmailSecurity from './pages/EmailSecurity';
import ThreatIntelligence from './pages/ThreatIntelligence';
import Vulnerabilities from './pages/Vulnerabilities';
import AIDetection from './pages/AIDetection';
import AutoResponse from './pages/AutoResponse';
import Reports from './pages/Reports';
import Settings from './pages/Settings';

function App() {
  return (
    <ErrorBoundary>
      <ThemeProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
            {/* Public routes */}
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />

            {/* Protected routes */}
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <Layout />
                </ProtectedRoute>
              }
            >
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="dashboard" element={<Dashboard />} />
              <Route path="network" element={<NetworkMonitor />} />
              <Route path="endpoints" element={<EndpointSecurity />} />
              <Route path="email" element={<EmailSecurity />} />
              <Route path="threat-intel" element={<ThreatIntelligence />} />
              <Route path="vulnerabilities" element={<Vulnerabilities />} />
              <Route path="ai-detection" element={<AIDetection />} />
              <Route path="auto-response" element={<AutoResponse />} />
              <Route path="reports" element={<Reports />} />
              <Route path="settings" element={<Settings />} />
            </Route>

              {/* Catch all - redirect to dashboard */}
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
            </BrowserRouter>
          </AuthProvider>
        </ThemeProvider>
    </ErrorBoundary>
  );
}

export default App;
