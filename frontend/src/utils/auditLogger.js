import { addDoc, collection, serverTimestamp } from 'firebase/firestore';
import { db } from '../firebase';

export async function logAuditAction({
  action,
  entityType,
  entityId,
  actorEmail,
  actorUid,
  details = '',
}) {
  try {
    await addDoc(collection(db, 'auditLogs'), {
      action,
      entityType,
      entityId,
      actorEmail: actorEmail || 'unknown',
      actorUid: actorUid || 'unknown',
      details,
      createdAt: serverTimestamp(),
      createdAtText: new Date().toLocaleString(),
    });
  } catch (error) {
    console.error('Audit log failed:', error);
  }
}