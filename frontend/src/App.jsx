import { Route, Routes } from 'react-router-dom';

import ProtectedRoute from './components/ProtectedRoute';
import Login from './pages/Login';
import Register from './pages/Register';
import Unauthorized from './pages/Unauthorized';
import AccountDisabled from './pages/AccountDisabled';
import Users from './pages/Users';
import PhishApp from './PhishApp';

const ADMIN_ONLY = ['admin'];
const ALL_ACTIVE_ROLES = ['admin', 'analyst', 'viewer'];

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />

      <Route
        path="/unauthorized"
        element={
          <ProtectedRoute>
            <Unauthorized />
          </ProtectedRoute>
        }
      />

      <Route path="/account-disabled" element={<AccountDisabled />} />

      <Route
        path="/users"
        element={
          <ProtectedRoute allowedRoles={ADMIN_ONLY}>
            <Users />
          </ProtectedRoute>
        }
      />

      <Route
        path="/*"
        element={
          <ProtectedRoute allowedRoles={ALL_ACTIVE_ROLES}>
            <PhishApp />
          </ProtectedRoute>
        }
      />
    </Routes>
  );
}