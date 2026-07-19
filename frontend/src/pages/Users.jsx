import { useEffect, useState } from 'react';
import {
  collection,
  doc,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  updateDoc,
} from 'firebase/firestore';
import { db } from '../firebase';
import { useAuth } from '../contexts/AuthContext';
import { logAuditAction } from '../utils/auditLogger';

export default function Users() {
  const [users, setUsers] = useState([]);
  const [search, setSearch] = useState('');
  const [message, setMessage] = useState('');

  const { currentUser, userProfile } = useAuth();

  useEffect(() => {
    const usersQuery = query(
      collection(db, 'users'),
      orderBy('createdAt', 'desc')
    );

    const unsubscribe = onSnapshot(usersQuery, (snapshot) => {
      setUsers(snapshot.docs.map((document) => ({
        id: document.id,
        ...document.data(),
      })));
    });

    return unsubscribe;
  }, []);

  async function updateUser(user, field, value) {
    await updateDoc(doc(db, 'users', user.id), {
      [field]: value,
      updatedAt: serverTimestamp(),
      updatedBy: currentUser?.email || '',
    });

    await logAuditAction({
      action: 'USER_UPDATED',
      entityType: 'user',
      entityId: user.id,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Updated ${user.email} ${field} to ${value}`,
    });

    setMessage(`User ${field} updated successfully.`);
  }

  const filteredUsers = users.filter((user) => {
    const text = `${user.name} ${user.email} ${user.role} ${user.status}`.toLowerCase();
    return text.includes(search.toLowerCase());
  });

  return (
    <div>
      <div className="hero">
        <p>Access Control</p>
        <h1>User Management</h1>
        <span>Manage analyst roles and account status.</span>
      </div>

      <section className="panel">
        <div className="table-header">
          <div>
            <h2>Registered Users</h2>
            <p className="muted">
              Only admins should manage roles and status.
            </p>
          </div>

          <input
            placeholder="Search users..."
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>

        {message && <p className="success">{message}</p>}

        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>UID</th>
            </tr>
          </thead>

          <tbody>
            {filteredUsers.length === 0 && (
              <tr>
                <td colSpan="5" className="empty">
                  No users found.
                </td>
              </tr>
            )}

            {filteredUsers.map((user) => (
              <tr key={user.id}>
                <td>
                  <strong>{user.name || 'Unnamed User'}</strong>
                </td>

                <td>{user.email}</td>

                <td>
                  <select
                    value={user.role || 'analyst'}
                    onChange={(event) => updateUser(user, 'role', event.target.value)}
                  >
                    <option value="admin">admin</option>
                    <option value="analyst">analyst</option>
                    <option value="viewer">viewer</option>
                  </select>
                </td>

                <td>
                  <select
                    value={user.status || 'active'}
                    onChange={(event) => updateUser(user, 'status', event.target.value)}
                  >
                    <option value="active">active</option>
                    <option value="disabled">disabled</option>
                  </select>
                </td>

                <td className="long-text">{user.id}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="panel">
        <h2>Role Permissions</h2>

        <div className="grid-2">
          <div className="fact">
            <span>Admin</span>
            <strong>Full access including user management.</strong>
          </div>

          <div className="fact">
            <span>Analyst</span>
            <strong>Can scan, investigate, report and review logs.</strong>
          </div>

          <div className="fact">
            <span>Viewer</span>
            <strong>Can view dashboard, reports and model info only.</strong>
          </div>

          <div className="fact">
            <span>Disabled</span>
            <strong>Cannot access the platform.</strong>
          </div>
        </div>
      </section>
    </div>
  );
}