import React, { useEffect, useState } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AppProvider } from './context/AppContext';
import { AppLayout } from './components/layout/AppLayout';
import { authService } from './services/authService';
import { DEMO_MODE } from './demoMode';

import { ApiDashboard } from './pages/ApiDashboard';
import { TargetManager } from './pages/TargetManager';
import { LiveScanner } from './pages/LiveScanner';
import { FindingsManager } from './pages/FindingsManager';
import { AIAssistant } from './pages/AIAssistant';
import { TestCasesManager } from './pages/TestCasesManager';
import { MLTraining } from './pages/MLTraining';
import { ReportCenter } from './pages/ReportCenter';
import { BackendSettings } from './pages/BackendSettings';
import { AuthPage } from './pages/AuthPage';

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  return DEMO_MODE || authService.isAuthenticated() ? <>{children}</> : <Navigate to="/auth" replace />;
};

export function App() {
  const [authReady, setAuthReady] = useState(false);
  const [authStartupError, setAuthStartupError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;

    authService.restoreSession().then((error) => {
      if (active) {
        setAuthStartupError(error);
        setAuthReady(true);
      }
    });

    return () => {
      active = false;
    };
  }, []);

  if (!authReady) {
    return null;
  }

  return (
    <AppProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/auth" element={<AuthPage initialError={authStartupError} />} />
          <Route path="/" element={<ProtectedRoute><AppLayout /></ProtectedRoute>}>
            <Route index element={<ApiDashboard />} />
            <Route path="targets" element={<TargetManager />} />
            <Route path="scanner" element={<LiveScanner />} />
            <Route path="vulnerabilities" element={<FindingsManager />} />
            <Route path="ai-analysis" element={<AIAssistant />} />
            <Route path="test-cases" element={<TestCasesManager />} />
            <Route path="ml-training" element={<MLTraining />} />
            <Route path="reports" element={<ReportCenter />} />
            <Route path="settings" element={<BackendSettings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
          <Route path="*" element={<Navigate to={DEMO_MODE || authService.isAuthenticated() ? '/' : '/auth'} replace />} />
        </Routes>
      </BrowserRouter>
    </AppProvider>
  );
}

export default App;
