import { useEffect, useMemo, useState } from 'react';
import { NavLink, Route, Routes } from 'react-router-dom';
import axios from 'axios';
import Papa from 'papaparse';
import jsPDF from 'jspdf';

import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  updateDoc,
} from 'firebase/firestore';

import './styles.css';
import { db } from './firebase';
import { useAuth } from './contexts/AuthContext';
import { logAuditAction } from './utils/auditLogger';

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000';

const COLORS = {
  phishing: '#ef4444',
  suspicious: '#f97316',
  legitimate: '#22c55e',
  'Critical Phishing': '#ef4444',
  'High Risk': '#f97316',
  Suspicious: '#eab308',
  'Low Risk': '#22c55e',
};

const LOCAL_INTEL_DB = {
  ip: {
    '45.67.89.10': {
      verdict: 'Malicious',
      score: 92,
      confidence: 'High',
      tags: ['botnet', 'bruteforce', 'proxy'],
      description: 'Observed in phishing campaigns and automated credential attacks.',
    },
    '185.220.101.1': {
      verdict: 'Suspicious',
      score: 78,
      confidence: 'Medium',
      tags: ['tor', 'anonymizer', 'scanner'],
      description: 'Known anonymizer infrastructure. Treat with caution.',
    },
  },
  domain: {
    'secure-paypal-login.example.com': {
      verdict: 'Malicious',
      score: 95,
      confidence: 'High',
      tags: ['phishing', 'brand-impersonation', 'credential-theft'],
      description: 'Demo phishing domain impersonating PayPal login workflow.',
    },
    'paypal-security-login.example.com': {
      verdict: 'Malicious',
      score: 93,
      confidence: 'High',
      tags: ['phishing', 'paypal', 'fake-login'],
      description: 'Suspicious domain pattern commonly used for fake login pages.',
    },
  },
  url: {
    'http://secure-paypal-login.example.com': {
      verdict: 'Malicious',
      score: 96,
      confidence: 'High',
      tags: ['phishing-url', 'credential-harvesting'],
      description: 'Known demo phishing URL used for credential harvesting simulation.',
    },
  },
  hash: {
    '44d88612fea8a8f36de82e1278abb02f': {
      verdict: 'Malicious',
      score: 98,
      confidence: 'High',
      tags: ['eicar-test', 'malware-test'],
      description: 'Common test hash used for malware workflow validation.',
    },
  },
};

export default function PhishApp() {
  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const { logout, currentUser, userProfile } = useAuth();
  const role = userProfile?.role || 'viewer';

  useEffect(() => {
    if (!currentUser) return undefined;

    const scansQuery = query(collection(db, 'scans'), orderBy('createdAt', 'desc'));

    const unsubscribe = onSnapshot(scansQuery, (snapshot) => {
      const allScans = snapshot.docs.map((document) => ({
        id: document.id,
        ...document.data(),
      }));

      const myScans = allScans.filter((scan) => scan.scannedByUid === currentUser.uid);

      setHistory(myScans);
      setHistoryLoading(false);
    });

    return unsubscribe;
  }, [currentUser]);

  async function saveScan(scan) {
    if (!currentUser) {
      alert('You must be logged in to save scan history.');
      return;
    }

    const scanData = {
      ...scan,
      scannedByUid: currentUser.uid,
      scannedByEmail: currentUser.email,
      analystName: userProfile?.name || 'Security Analyst',
      createdAt: serverTimestamp(),
      createdAtText: new Date().toLocaleString(),
    };

    const scanRef = await addDoc(collection(db, 'scans'), scanData);

    await logAuditAction({
      action: 'SCAN_CREATED',
      entityType: 'scan',
      entityId: scanRef.id,
      actorEmail: currentUser.email,
      actorUid: currentUser.uid,
      details: `Scanned ${scan.inputType || 'url'}: ${scan.input || 'unknown'} with prediction ${scan.prediction}`,
    });
  }

  async function clearHistory() {
    const confirmClear = window.confirm(
      'Are you sure you want to delete your scan history? This action cannot be undone.'
    );

    if (!confirmClear) return;

    const myScans = history.filter((scan) => scan.scannedByUid === currentUser.uid);

    for (const scan of myScans) {
      await deleteDoc(doc(db, 'scans', scan.id));
    }

    await logAuditAction({
      action: 'SCAN_HISTORY_CLEARED',
      entityType: 'scan',
      entityId: 'bulk-delete',
      actorEmail: currentUser.email,
      actorUid: currentUser.uid,
      details: `Cleared ${myScans.length} scan history records.`,
    });
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-box">
          <div className="logo">P</div>
          <div>
            <h2>PhishShield AI</h2>
            <p>Phishing Detection Platform</p>
          </div>
        </div>

        <nav>
          <NavLink to="/" end>Dashboard</NavLink>

          {['admin', 'analyst'].includes(role) && (
            <>
              <NavLink to="/url-scanner">URL Scanner</NavLink>
              <NavLink to="/email-scanner">Email Scanner</NavLink>
              <NavLink to="/domain-analyzer">Domain Analyzer</NavLink>
              <NavLink to="/batch-scanner">Batch Scanner</NavLink>
              <NavLink to="/history">History</NavLink>
              <NavLink to="/incidents">Incidents</NavLink>
              <NavLink to="/threat-intel">Threat Intel</NavLink>
              <NavLink to="/audit-logs">Audit Logs</NavLink>
            </>
          )}

          <NavLink to="/reports">Reports</NavLink>
          <NavLink to="/model-info">Model Info</NavLink>

          {role === 'admin' && <NavLink to="/users">Users</NavLink>}
          {['admin', 'analyst'].includes(role) && (
            <NavLink to="/settings">Settings</NavLink>
          )}
        </nav>

        <div className="backend-status">
          Logged in: {currentUser?.email}
          <br />
          Role: {userProfile?.role || 'analyst'}
        </div>

        <button className="danger" onClick={logout}>Logout</button>

        <div className="backend-status">
          <span className="pulse"></span>
          Backend: {API_URL}
        </div>
      </aside>

      <main className="main">
        <Routes>
          <Route path="/" element={<Dashboard history={history} historyLoading={historyLoading} />} />
          <Route path="/url-scanner" element={<RoleGuard allowedRoles={['admin', 'analyst']}><UrlScanner onSave={saveScan} /></RoleGuard>} />
          <Route path="/email-scanner" element={<RoleGuard allowedRoles={['admin', 'analyst']}><EmailScanner onSave={saveScan} /></RoleGuard>} />
          <Route path="/domain-analyzer" element={<RoleGuard allowedRoles={['admin', 'analyst']}><DomainAnalyzer onSave={saveScan} /></RoleGuard>} />
          <Route path="/batch-scanner" element={<RoleGuard allowedRoles={['admin', 'analyst']}><BatchScanner onSave={saveScan} /></RoleGuard>} />
          <Route path="/history" element={<RoleGuard allowedRoles={['admin', 'analyst']}><History history={history} clearHistory={clearHistory} /></RoleGuard>} />
          <Route path="/incidents" element={<RoleGuard allowedRoles={['admin', 'analyst']}><Incidents history={history} /></RoleGuard>} />
          <Route path="/reports" element={<Reports history={history} />} />
          <Route path="/threat-intel" element={<RoleGuard allowedRoles={['admin', 'analyst']}><ThreatIntel history={history} /></RoleGuard>} />
          <Route path="/audit-logs" element={<RoleGuard allowedRoles={['admin', 'analyst']}><AuditLogs /></RoleGuard>} />
          <Route path="/model-info" element={<ModelInfo />} />
          <Route
            path="/settings"
            element={
              <RoleGuard allowedRoles={['admin', 'analyst']}>
                <Settings />
              </RoleGuard>
            }
          />
        </Routes>
      </main>
    </div>
  );
}

function RoleGuard({ allowedRoles, children }) {
  const { userProfile } = useAuth();
  const role = userProfile?.role || 'viewer';

  if (!allowedRoles.includes(role)) {
    return (
      <div>
        <Hero
          eyebrow="Access Control"
          title="Access Denied"
          description="Your current role does not have permission to access this module."
        />
      </div>
    );
  }

  return children;
}

function Dashboard({ history, historyLoading }) {
  const stats = useMemo(() => {
    const total = history.length;
    const phishing = history.filter((item) => item.prediction === 'phishing').length;
    const suspicious = history.filter((item) => item.prediction === 'suspicious').length;
    const legitimate = history.filter((item) => item.prediction === 'legitimate').length;
    const avgRisk = total
      ? Math.round(history.reduce((sum, item) => sum + Number(item.riskScore || 0), 0) / total)
      : 0;

    return { total, phishing, suspicious, legitimate, avgRisk };
  }, [history]);

  const predictionData = [
    { name: 'phishing', value: stats.phishing },
    { name: 'suspicious', value: stats.suspicious },
    { name: 'legitimate', value: stats.legitimate },
  ];

  const riskData = [
    { name: 'Critical', value: history.filter((item) => item.riskLevel === 'Critical Phishing').length },
    { name: 'High', value: history.filter((item) => item.riskLevel === 'High Risk').length },
    { name: 'Suspicious', value: history.filter((item) => item.riskLevel === 'Suspicious').length },
    { name: 'Low', value: history.filter((item) => item.riskLevel === 'Low Risk').length },
  ];

  return (
    <div>
      <Hero eyebrow="AI Phishing Defense" title="Dashboard" description="Monitor URL, email and domain phishing scan analytics." />

      {historyLoading && <p className="success">Loading scan history from Firestore...</p>}

      <div className="cards">
        <Metric title="Total Scans" value={stats.total} />
        <Metric title="Phishing" value={stats.phishing} danger />
        <Metric title="Suspicious" value={stats.suspicious} warning />
        <Metric title="Average Risk" value={`${stats.avgRisk}/100`} />
      </div>

      <div className="grid-2">
        <section className="panel">
          <h2>Prediction Distribution</h2>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie data={predictionData} dataKey="value" nameKey="name" outerRadius={90} label>
                {predictionData.map((item) => <Cell key={item.name} fill={COLORS[item.name]} />)}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </section>

        <section className="panel">
          <h2>Risk Levels</h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={riskData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="name" stroke="#94a3b8" />
              <YAxis stroke="#94a3b8" />
              <Tooltip />
              <Bar dataKey="value" fill="#38bdf8" radius={[8, 8, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </section>
      </div>

      <section className="panel">
        <h2>Recent Scans</h2>
        <ScanTable scans={history.slice(0, 8)} />
      </section>
    </div>
  );
}

function UrlScanner({ onSave }) {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  async function scanUrl() {
    if (!url.trim()) {
      alert('Please enter a URL.');
      return;
    }

    setLoading(true);
    setResult(null);

    try {
      const response = await axios.post(`${API_URL}/predict-url`, { url });
      setResult(response.data);
      await onSave(response.data);
    } catch (error) {
      alert('Backend error. Make sure FastAPI is running on http://127.0.0.1:8000');
      console.error(error);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <Hero eyebrow="URL Analysis" title="URL Scanner" description="Scan suspicious URLs using machine learning, risk scoring and explanation engine." />

      <section className="panel">
        <label>Enter URL</label>

        <div className="input-row">
          <input
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="Example: http://secure-paypal-login.example.com"
          />
          <button onClick={scanUrl} disabled={loading}>{loading ? 'Scanning...' : 'Scan URL'}</button>
        </div>

        <div className="quick-tests">
          <button className="ghost" onClick={() => setUrl('https://google.com')}>Legitimate Test</button>
          <button className="ghost" onClick={() => setUrl('http://secure-paypal-login.example.com')}>Phishing Test</button>
          <button className="ghost" onClick={() => setUrl('http://192.168.1.10/verify')}>IP URL Test</button>
        </div>
      </section>

      {result && <ResultCard result={result} />}
    </div>
  );
}

function EmailScanner({ onSave }) {
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  async function scanEmail() {
    if (!subject.trim() && !body.trim()) {
      alert('Please enter email subject or body.');
      return;
    }

    setLoading(true);
    setResult(null);

    try {
      const response = await axios.post(`${API_URL}/predict-email`, { subject, body });
      const savedScan = {
        input: subject || body.slice(0, 80),
        inputType: 'email',
        ...response.data,
      };
      setResult(savedScan);
      await onSave(savedScan);
    } catch (error) {
      alert('Backend error while scanning email.');
      console.error(error);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <Hero eyebrow="Email Security" title="Email Scanner" description="Analyze email subject and body for phishing language and malicious links." />

      <section className="panel">
        <label>Email Subject</label>
        <input
          value={subject}
          onChange={(event) => setSubject(event.target.value)}
          placeholder="Example: Urgent account verification required"
        />

        <label>Email Body</label>
        <textarea
          value={body}
          onChange={(event) => setBody(event.target.value)}
          placeholder="Paste suspicious email body here..."
        />

        <button onClick={scanEmail} disabled={loading}>{loading ? 'Analyzing...' : 'Analyze Email'}</button>

        <button
          className="ghost"
          onClick={() => {
            setSubject('Urgent account verification');
            setBody('Your account is suspended. Click here http://secure-paypal-login.example.com to verify your password.');
          }}
        >
          Load Demo Email
        </button>
      </section>

      {result && <ResultCard result={result} />}
    </div>
  );
}

function DomainAnalyzer({ onSave }) {
  const [domain, setDomain] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  async function analyzeDomain() {
    if (!domain.trim()) {
      alert('Please enter a domain.');
      return;
    }

    setLoading(true);
    setResult(null);

    try {
      const response = await axios.post(`${API_URL}/analyze-domain`, { domain });
      const savedScan = {
        input: domain,
        inputType: 'domain',
        ...response.data,
      };
      setResult(savedScan);
      await onSave(savedScan);
    } catch (error) {
      alert('Backend error while analyzing domain.');
      console.error(error);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <Hero eyebrow="Domain Intelligence" title="Domain Analyzer" description="Analyze suspicious domains for phishing indicators, brand impersonation and risky structure." />

      <section className="panel">
        <label>Enter Domain</label>

        <div className="input-row">
          <input
            value={domain}
            onChange={(event) => setDomain(event.target.value)}
            placeholder="Example: paypal-security-login.example.com"
          />
          <button onClick={analyzeDomain} disabled={loading}>{loading ? 'Analyzing...' : 'Analyze Domain'}</button>
        </div>

        <div className="quick-tests">
          <button className="ghost" onClick={() => setDomain('google.com')}>Legitimate Domain</button>
          <button className="ghost" onClick={() => setDomain('paypal-security-login.example.com')}>Phishing Domain</button>
        </div>
      </section>

      {result && <ResultCard result={result} />}
    </div>
  );
}

function BatchScanner({ onSave }) {
  const [results, setResults] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(false);

  async function handleCsvUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    Papa.parse(file, {
      header: true,
      skipEmptyLines: true,
      complete: async (parsed) => {
        const urls = parsed.data.map((row) => row.url || row.URL || row.link).filter(Boolean);

        if (urls.length === 0) {
          alert('CSV must contain a url column.');
          return;
        }

        setLoading(true);

        try {
          const response = await axios.post(`${API_URL}/batch-scan`, { urls });
          setSummary(response.data);
          setResults(response.data.results || []);

          for (const scan of response.data.results || []) {
            if (!scan.error) await onSave(scan);
          }
        } catch (error) {
          alert('Backend error during batch scan.');
          console.error(error);
        } finally {
          setLoading(false);
        }
      },
    });
  }

  return (
    <div>
      <Hero eyebrow="Bulk Analysis" title="Batch Scanner" description="Upload a CSV file containing URLs and scan them in bulk." />

      <section className="panel">
        <p className="muted">CSV format:</p>
        <pre className="code-box">{`url
https://google.com
http://secure-paypal-login.example.com`}</pre>
        <input type="file" accept=".csv" onChange={handleCsvUpload} />
        {loading && <p className="success">Scanning URLs...</p>}
      </section>

      {summary && (
        <div className="cards">
          <Metric title="Total" value={summary.total} />
          <Metric title="Phishing" value={summary.phishing} danger />
          <Metric title="Suspicious" value={summary.suspicious} warning />
          <Metric title="Legitimate" value={summary.legitimate} />
        </div>
      )}

      <section className="panel">
        <h2>Batch Results</h2>
        <ScanTable scans={results} />
      </section>
    </div>
  );
}

function History({ history, clearHistory }) {
  const [search, setSearch] = useState('');

  const filtered = history.filter((item) => {
    const text = `${item.input} ${item.inputType} ${item.prediction} ${item.riskLevel}`.toLowerCase();
    return text.includes(search.toLowerCase());
  });

  return (
    <div>
      <Hero eyebrow="Scan Records" title="History" description="View cloud scan results saved in Firebase Firestore." />

      <section className="panel">
        <div className="table-header">
          <input placeholder="Search history..." value={search} onChange={(event) => setSearch(event.target.value)} />
          <button className="danger" onClick={clearHistory}>Clear My History</button>
        </div>
        <ScanTable scans={filtered} />
      </section>
    </div>
  );
}

function Incidents({ history }) {
  const { currentUser, userProfile } = useAuth();

  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [noteText, setNoteText] = useState('');
  const [resolutionText, setResolutionText] = useState('');
  const [message, setMessage] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  useEffect(() => {
    if (!currentUser) return undefined;

    const incidentsQuery = query(collection(db, 'incidents'), orderBy('createdAt', 'desc'));

    const unsubscribe = onSnapshot(incidentsQuery, (snapshot) => {
      const allIncidents = snapshot.docs.map((document) => ({
        id: document.id,
        ...document.data(),
      }));

      const myIncidents = allIncidents.filter((incident) => incident.ownerUid === currentUser.uid);

      setIncidents(myIncidents);

      setSelectedIncident((previous) => {
        if (!previous) return null;
        return myIncidents.find((incident) => incident.id === previous.id) || null;
      });
    });

    return unsubscribe;
  }, [currentUser]);

  const highRiskScans = history.filter((scan) => Number(scan.riskScore || 0) >= 61);

  const filteredIncidents = statusFilter === 'all'
    ? incidents
    : incidents.filter((incident) => incident.status === statusFilter);

  async function createIncidentFromScan(scan) {
    const alreadyExists = incidents.some((incident) => incident.scanId === scan.id);

    if (alreadyExists) {
      setMessage('Incident already exists for this scan.');
      return;
    }

    const incidentData = {
      title: buildIncidentTitle(scan),
      scanId: scan.id || '',
      input: scan.input || '',
      inputType: scan.inputType || 'url',
      prediction: scan.prediction || 'unknown',
      riskScore: Number(scan.riskScore || 0),
      riskLevel: scan.riskLevel || 'Unknown',
      severity: severityFromRisk(scan.riskScore),
      status: 'open',
      assignedTo: currentUser?.email || '',
      ownerUid: currentUser?.uid || '',
      ownerEmail: currentUser?.email || '',
      analystName: userProfile?.name || 'Security Analyst',
      reasons: scan.reasons || [],
      recommendations: scan.recommendations || [],
      notes: [],
      timeline: [
        {
          action: 'Incident created from phishing scan',
          actor: currentUser?.email || 'analyst',
          time: new Date().toLocaleString(),
        },
      ],
      createdAt: serverTimestamp(),
      createdAtText: new Date().toLocaleString(),
      updatedAt: serverTimestamp(),
    };

    const incidentRef = await addDoc(collection(db, 'incidents'), incidentData);

    await logAuditAction({
      action: 'INCIDENT_CREATED',
      entityType: 'incident',
      entityId: incidentRef.id,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Created incident from scan: ${scan.input}`,
    });

    setMessage('Incident created successfully.');
  }

  async function updateIncidentStatus(incident, status) {
    const timelineEvent = {
      action: `Status changed to ${status}`,
      actor: currentUser?.email || 'analyst',
      time: new Date().toLocaleString(),
    };

    await updateDoc(doc(db, 'incidents', incident.id), {
      status,
      timeline: [...(incident.timeline || []), timelineEvent],
      updatedAt: serverTimestamp(),
      updatedAtText: new Date().toLocaleString(),
    });

    await logAuditAction({
      action: 'INCIDENT_STATUS_UPDATED',
      entityType: 'incident',
      entityId: incident.id,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Incident status changed to ${status}: ${incident.title}`,
    });

    setMessage(`Incident status updated to ${status}.`);
  }

  async function addIncidentNote(incident) {
    if (!noteText.trim()) {
      setMessage('Please enter a note first.');
      return;
    }

    const note = {
      text: noteText.trim(),
      author: userProfile?.name || currentUser?.email || 'Security Analyst',
      email: currentUser?.email || '',
      time: new Date().toLocaleString(),
    };

    const timelineEvent = {
      action: 'Investigation note added',
      actor: currentUser?.email || 'analyst',
      time: new Date().toLocaleString(),
    };

    await updateDoc(doc(db, 'incidents', incident.id), {
      notes: [...(incident.notes || []), note],
      timeline: [...(incident.timeline || []), timelineEvent],
      updatedAt: serverTimestamp(),
      updatedAtText: new Date().toLocaleString(),
    });

    await logAuditAction({
      action: 'INCIDENT_NOTE_ADDED',
      entityType: 'incident',
      entityId: incident.id,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Added investigation note to incident: ${incident.title}`,
    });

    setNoteText('');
    setMessage('Investigation note added.');
  }

  async function resolveIncident(incident) {
    if (!resolutionText.trim()) {
      setMessage('Please enter resolution notes before resolving.');
      return;
    }

    const resolutionNote = {
      text: resolutionText.trim(),
      author: userProfile?.name || currentUser?.email || 'Security Analyst',
      email: currentUser?.email || '',
      time: new Date().toLocaleString(),
    };

    const timelineEvent = {
      action: 'Incident resolved',
      actor: currentUser?.email || 'analyst',
      time: new Date().toLocaleString(),
    };

    await updateDoc(doc(db, 'incidents', incident.id), {
      status: 'resolved',
      resolutionNotes: resolutionText.trim(),
      notes: [...(incident.notes || []), resolutionNote],
      timeline: [...(incident.timeline || []), timelineEvent],
      resolvedAtText: new Date().toLocaleString(),
      updatedAt: serverTimestamp(),
      updatedAtText: new Date().toLocaleString(),
    });

    await logAuditAction({
      action: 'INCIDENT_RESOLVED',
      entityType: 'incident',
      entityId: incident.id,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Resolved phishing incident: ${incident.title}`,
    });

    setResolutionText('');
    setMessage('Incident resolved successfully.');
  }

  return (
    <div>
      <Hero eyebrow="Phishing Response" title="Incident Management" description="Create and manage incidents from high-risk phishing scans." />

      <div className="cards">
        <Metric title="High-Risk Scans" value={highRiskScans.length} danger />
        <Metric title="Total Incidents" value={incidents.length} />
        <Metric title="Open" value={incidents.filter((i) => i.status === 'open').length} warning />
        <Metric title="Resolved" value={incidents.filter((i) => i.status === 'resolved').length} />
      </div>

      {message && <p className="success">{message}</p>}

      <section className="panel">
        <h2>High-Risk Scans</h2>
        <p className="muted">Create incidents from phishing, suspicious or high-risk scan results.</p>

        <table>
          <thead>
            <tr>
              <th>Input</th>
              <th>Type</th>
              <th>Prediction</th>
              <th>Risk</th>
              <th>Risk Level</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {highRiskScans.length === 0 && (
              <tr><td colSpan="6" className="empty">No high-risk scans found. Scan a phishing URL first.</td></tr>
            )}

            {highRiskScans.map((scan) => {
              const exists = incidents.some((incident) => incident.scanId === scan.id);

              return (
                <tr key={scan.id}>
                  <td className="long-text">{scan.input}</td>
                  <td>{scan.inputType || 'url'}</td>
                  <td><span className={`badge ${scan.prediction}`}>{scan.prediction}</span></td>
                  <td>{scan.riskScore}</td>
                  <td>{scan.riskLevel}</td>
                  <td>
                    <button disabled={exists} onClick={() => createIncidentFromScan(scan)}>
                      {exists ? 'Incident Created' : 'Create Incident'}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section className="panel">
        <div className="table-header">
          <div>
            <h2>Incident Queue</h2>
            <p className="muted">Track investigation status and resolution.</p>
          </div>
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
        </div>

        <table>
          <thead>
            <tr>
              <th>Incident</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Risk</th>
              <th>Assigned</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {filteredIncidents.length === 0 && (
              <tr><td colSpan="6" className="empty">No incidents found.</td></tr>
            )}

            {filteredIncidents.map((incident) => (
              <tr key={incident.id}>
                <td>
                  <strong>{incident.title}</strong><br />
                  <span className="muted long-text">{incident.input}</span>
                </td>
                <td><span className={`severity-pill ${incident.severity}`}>{incident.severity}</span></td>
                <td>{incident.status}</td>
                <td>{incident.riskScore}/100</td>
                <td>{incident.assignedTo}</td>
                <td><button onClick={() => setSelectedIncident(incident)}>Open Workspace</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {selectedIncident && (
        <section className="incident-workspace panel">
          <div className="workspace-header">
            <div>
              <p className="eyebrow">Incident Workspace</p>
              <h2>{selectedIncident.title}</h2>
              <p className="muted long-text">{selectedIncident.input}</p>
            </div>
            <button className="ghost" onClick={() => setSelectedIncident(null)}>Close</button>
          </div>

          <div className="facts-grid">
            <Fact label="Prediction" value={selectedIncident.prediction} />
            <Fact label="Risk Score" value={`${selectedIncident.riskScore}/100`} />
            <Fact label="Risk Level" value={selectedIncident.riskLevel} />
            <Fact label="Input Type" value={selectedIncident.inputType} />
          </div>

          <div className="grid-2">
            <section>
              <h3>Status Control</h3>
              <div className="quick-tests">
                <button onClick={() => updateIncidentStatus(selectedIncident, 'investigating')}>Mark Investigating</button>
                <button className="ghost" onClick={() => updateIncidentStatus(selectedIncident, 'false_positive')}>False Positive</button>
              </div>

              <h3>Reasons</h3>
              <ul className="list">
                {(selectedIncident.reasons || []).map((reason) => <li key={reason}>{reason}</li>)}
              </ul>

              <h3>Recommendations</h3>
              <ul className="list">
                {(selectedIncident.recommendations || []).map((item) => <li key={item}>{item}</li>)}
              </ul>
            </section>

            <section>
              <h3>Timeline</h3>
              <div className="timeline-box">
                {(selectedIncident.timeline || []).slice().reverse().map((item, index) => (
                  <div className="timeline-item" key={index}>
                    <strong>{item.action}</strong>
                    <span>{item.time}</span>
                    <p>{item.actor}</p>
                  </div>
                ))}
              </div>
            </section>
          </div>

          <section>
            <h3>Investigation Notes</h3>
            {(selectedIncident.notes || []).length === 0 && <p className="muted">No notes added yet.</p>}

            {(selectedIncident.notes || []).map((note, index) => (
              <div className="note-card" key={index}>
                <strong>{note.author}</strong>
                <span>{note.time}</span>
                <p>{note.text}</p>
              </div>
            ))}

            <textarea value={noteText} onChange={(event) => setNoteText(event.target.value)} placeholder="Write investigation note..." />
            <button onClick={() => addIncidentNote(selectedIncident)}>Add Note</button>
          </section>

          <section>
            <h3>Resolve Incident</h3>
            <textarea value={resolutionText} onChange={(event) => setResolutionText(event.target.value)} placeholder="Write resolution notes before closing the incident..." />
            <button className="danger" onClick={() => resolveIncident(selectedIncident)}>Resolve Incident</button>
          </section>
        </section>
      )}
    </div>
  );
}

function Reports({ history }) {
  const { currentUser } = useAuth();
  const [incidents, setIncidents] = useState([]);
  const [reportRange, setReportRange] = useState('all');
  const [message, setMessage] = useState('');

  useEffect(() => {
    if (!currentUser) return undefined;

    const incidentsQuery = query(collection(db, 'incidents'), orderBy('createdAt', 'desc'));

    const unsubscribe = onSnapshot(incidentsQuery, (snapshot) => {
      const allIncidents = snapshot.docs.map((document) => ({
        id: document.id,
        ...document.data(),
      }));

      const myIncidents = allIncidents.filter((incident) => incident.ownerUid === currentUser.uid);

      setIncidents(myIncidents);
    });

    return unsubscribe;
  }, [currentUser]);

  const filteredScans = filterByReportRange(history, reportRange);
  const filteredIncidents = filterByReportRange(incidents, reportRange);

  const totalScans = filteredScans.length;
  const phishingCount = filteredScans.filter((scan) => scan.prediction === 'phishing').length;
  const suspiciousCount = filteredScans.filter((scan) => scan.prediction === 'suspicious').length;
  const legitimateCount = filteredScans.filter((scan) => scan.prediction === 'legitimate').length;
  const highRiskCount = filteredScans.filter((scan) => Number(scan.riskScore || 0) >= 61).length;

  const averageRisk = totalScans
    ? Math.round(filteredScans.reduce((sum, scan) => sum + Number(scan.riskScore || 0), 0) / totalScans)
    : 0;

  const openIncidents = filteredIncidents.filter((incident) => incident.status !== 'resolved').length;
  const resolvedIncidents = filteredIncidents.filter((incident) => incident.status === 'resolved').length;

  const topRiskyScans = [...filteredScans]
    .sort((a, b) => Number(b.riskScore || 0) - Number(a.riskScore || 0))
    .slice(0, 8);

  const predictionData = [
    { name: 'phishing', value: phishingCount },
    { name: 'suspicious', value: suspiciousCount },
    { name: 'legitimate', value: legitimateCount },
  ];

  function downloadPdfReport() {
    const pdf = new jsPDF();
    let y = 18;

    pdf.setFontSize(18);
    pdf.text('PhishShield AI Executive Report', 14, y);
    y += 10;

    pdf.setFontSize(10);
    pdf.text(`Generated: ${new Date().toLocaleString()}`, 14, y);
    y += 6;
    pdf.text(`Analyst: ${currentUser?.email || 'Unknown'}`, 14, y);
    y += 6;
    pdf.text(`Report Range: ${reportRangeLabel(reportRange)}`, 14, y);
    y += 12;

    pdf.setFontSize(14);
    pdf.text('1. Summary', 14, y);
    y += 8;

    pdf.setFontSize(10);

    const summary = [
      `Total Scans: ${totalScans}`,
      `Phishing Detected: ${phishingCount}`,
      `Suspicious: ${suspiciousCount}`,
      `Legitimate: ${legitimateCount}`,
      `High Risk Scans: ${highRiskCount}`,
      `Average Risk Score: ${averageRisk}/100`,
      `Total Incidents: ${filteredIncidents.length}`,
      `Open Incidents: ${openIncidents}`,
      `Resolved Incidents: ${resolvedIncidents}`,
    ];

    summary.forEach((line) => {
      pdf.text(line, 14, y);
      y += 7;
    });

    y += 4;

    pdf.setFontSize(14);
    pdf.text('2. Top High-Risk Scans', 14, y);
    y += 8;

    pdf.setFontSize(10);

    if (topRiskyScans.length === 0) {
      pdf.text('No high-risk scans available.', 14, y);
      y += 7;
    }

    topRiskyScans.forEach((scan, index) => {
      const text = `${index + 1}. ${scan.input} | ${scan.prediction} | Risk: ${scan.riskScore}/100`;
      const lines = pdf.splitTextToSize(text, 180);

      if (y > 275) {
        pdf.addPage();
        y = 18;
      }

      pdf.text(lines, 14, y);
      y += lines.length * 6 + 2;
    });

    y += 6;

    if (y > 250) {
      pdf.addPage();
      y = 18;
    }

    pdf.setFontSize(14);
    pdf.text('3. Recommendations', 14, y);
    y += 8;

    pdf.setFontSize(10);

    getReportRecommendations({
      phishingCount,
      suspiciousCount,
      highRiskCount,
      openIncidents,
    }).forEach((recommendation) => {
      const lines = pdf.splitTextToSize(`- ${recommendation}`, 180);
      pdf.text(lines, 14, y);
      y += lines.length * 6 + 2;
    });

    pdf.save('phishshield-ai-report.pdf');

    logAuditAction({
      action: 'REPORT_PDF_DOWNLOADED',
      entityType: 'report',
      entityId: 'executive-report',
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: 'Downloaded PhishShield AI executive PDF report.',
    });

    setMessage('PDF report downloaded successfully.');
  }

  function exportScansCsv() {
    const fields = ['input', 'inputType', 'prediction', 'confidence', 'riskScore', 'riskLevel', 'createdAtText'];

    downloadCsv('phishshield-scans.csv', filteredScans, fields);

    logAuditAction({
      action: 'SCANS_CSV_EXPORTED',
      entityType: 'report',
      entityId: 'scans-csv',
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: 'Exported scan history CSV.',
    });

    setMessage('Scans CSV exported successfully.');
  }

  function exportIncidentsCsv() {
    const fields = ['title', 'input', 'inputType', 'prediction', 'riskScore', 'riskLevel', 'severity', 'status', 'assignedTo', 'createdAtText', 'resolvedAtText'];

    downloadCsv('phishshield-incidents.csv', filteredIncidents, fields);

    logAuditAction({
      action: 'INCIDENTS_CSV_EXPORTED',
      entityType: 'report',
      entityId: 'incidents-csv',
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: 'Exported incident CSV.',
    });

    setMessage('Incidents CSV exported successfully.');
  }

  return (
    <div>
      <Hero eyebrow="Executive Reporting" title="Reports" description="Generate phishing detection reports, export scan data and summarize incident response activity." />

      <section className="panel">
        <div className="table-header">
          <div>
            <h2>Report Controls</h2>
            <p className="muted">Choose report range and export format.</p>
          </div>
          <select value={reportRange} onChange={(event) => setReportRange(event.target.value)}>
            <option value="all">All Time</option>
            <option value="today">Today</option>
            <option value="7days">Last 7 Days</option>
            <option value="30days">Last 30 Days</option>
          </select>
        </div>

        <div className="quick-tests">
          <button onClick={downloadPdfReport}>Download PDF Report</button>
          <button className="ghost" onClick={exportScansCsv}>Export Scans CSV</button>
          <button className="ghost" onClick={exportIncidentsCsv}>Export Incidents CSV</button>
        </div>

        {message && <p className="success">{message}</p>}
      </section>

      <div className="cards">
        <Metric title="Total Scans" value={totalScans} />
        <Metric title="Phishing" value={phishingCount} danger />
        <Metric title="Suspicious" value={suspiciousCount} warning />
        <Metric title="Average Risk" value={`${averageRisk}/100`} />
      </div>

      <div className="cards">
        <Metric title="High Risk" value={highRiskCount} danger />
        <Metric title="Incidents" value={filteredIncidents.length} />
        <Metric title="Open Incidents" value={openIncidents} warning />
        <Metric title="Resolved" value={resolvedIncidents} />
      </div>

      <div className="grid-2">
        <section className="panel">
          <h2>Prediction Breakdown</h2>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie data={predictionData} dataKey="value" nameKey="name" outerRadius={90} label>
                {predictionData.map((item) => <Cell key={item.name} fill={COLORS[item.name]} />)}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </section>

        <section className="panel">
          <h2>Executive Recommendations</h2>
          <ul className="list">
            {getReportRecommendations({ phishingCount, suspiciousCount, highRiskCount, openIncidents }).map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </section>
      </div>

      <section className="panel">
        <h2>Top High-Risk Scans</h2>
        <ScanTable scans={topRiskyScans} />
      </section>

      <section className="panel">
        <h2>Incident Summary</h2>
        <table>
          <thead>
            <tr>
              <th>Incident</th>
              <th>Risk</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Created</th>
            </tr>
          </thead>
          <tbody>
            {filteredIncidents.length === 0 && <tr><td colSpan="5" className="empty">No incidents found.</td></tr>}
            {filteredIncidents.slice(0, 10).map((incident) => (
              <tr key={incident.id}>
                <td><strong>{incident.title}</strong><br /><span className="muted long-text">{incident.input}</span></td>
                <td>{incident.riskScore}/100</td>
                <td><span className={`severity-pill ${incident.severity}`}>{incident.severity}</span></td>
                <td>{incident.status}</td>
                <td>{incident.createdAtText || '-'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}

function ThreatIntel({ history }) {
  const { currentUser } = useAuth();
  const [indicatorType, setIndicatorType] = useState('domain');
  const [indicator, setIndicator] = useState('');
  const [result, setResult] = useState(null);
  const [message, setMessage] = useState('');

  const relatedScans = useMemo(() => {
    if (!indicator.trim()) return [];
    const value = indicator.trim().toLowerCase();

    return history.filter((scan) => {
      const text = `${scan.input} ${scan.prediction} ${scan.riskLevel}`.toLowerCase();
      return text.includes(value);
    }).slice(0, 10);
  }, [history, indicator]);

  async function lookupIndicator() {
    setMessage('');
    const value = indicator.trim().toLowerCase();

    if (!value) {
      setMessage('Please enter an indicator value.');
      return;
    }

    const validation = validateIndicator(indicatorType, value);

    if (!validation.valid) {
      setMessage(validation.message);
      return;
    }

    const intel = enrichIndicator(indicatorType, value, relatedScans.length);
    setResult(intel);

    await logAuditAction({
      action: 'THREAT_INTEL_LOOKUP',
      entityType: 'threatIntel',
      entityId: value,
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: `Looked up ${indicatorType}: ${value} (${intel.verdict}, score ${intel.score})`,
    });
  }

  function loadDemo(type, value) {
    setIndicatorType(type);
    setIndicator(value);
    setResult(null);
    setMessage('Demo indicator loaded. Click Lookup IOC.');
  }

  return (
    <div>
      <Hero eyebrow="Threat Intelligence" title="IOC Lookup" description="Analyze domains, URLs, IPs and file hashes using local threat intelligence." />

      <div className="grid-2">
        <section className="panel">
          <h2>Lookup Indicator</h2>
          <label>Indicator Type</label>
          <select
            value={indicatorType}
            onChange={(event) => {
              setIndicatorType(event.target.value);
              setResult(null);
              setMessage('');
            }}
          >
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="ip">IP Address</option>
            <option value="hash">File Hash</option>
          </select>

          <label>Indicator Value</label>
          <input value={indicator} onChange={(event) => setIndicator(event.target.value)} placeholder={placeholderForIndicator(indicatorType)} />

          {message && <p className="success">{message}</p>}

          <button onClick={lookupIndicator}>Lookup IOC</button>

          <h3>Demo Indicators</h3>
          <div className="quick-tests">
            <button className="ghost" onClick={() => loadDemo('domain', 'secure-paypal-login.example.com')}>Demo Domain</button>
            <button className="ghost" onClick={() => loadDemo('url', 'http://secure-paypal-login.example.com')}>Demo URL</button>
            <button className="ghost" onClick={() => loadDemo('ip', '45.67.89.10')}>Demo IP</button>
            <button className="ghost" onClick={() => loadDemo('hash', '44d88612fea8a8f36de82e1278abb02f')}>Demo Hash</button>
          </div>
        </section>

        <section className="panel">
          <h2>Threat Context</h2>
          {!result && <p className="muted">Enter an indicator and click Lookup IOC to view threat context.</p>}

          {result && (
            <div>
              <div className="result-header">
                <div>
                  <p className="eyebrow">Verdict</p>
                  <h2 className={`verdict ${result.verdict.toLowerCase().replace(' ', '-')}`}>{result.verdict}</h2>
                  <p className="muted">{result.indicator}</p>
                </div>
                <div className={`risk-circle ${riskClass(result.score)}`}>
                  <strong>{result.score}</strong>
                  <span>/100</span>
                </div>
              </div>

              <div className="facts-grid">
                <Fact label="Type" value={result.type} />
                <Fact label="Confidence" value={result.confidence} />
                <Fact label="Related Scans" value={result.relatedCount} />
                <Fact label="Source" value="Local Intel DB" />
              </div>

              <h3>Description</h3>
              <p className="muted">{result.description}</p>

              <h3>Tags</h3>
              <div className="tag-list">
                {result.tags.map((tag) => <span key={tag}>{tag}</span>)}
              </div>

              <h3>Recommended Actions</h3>
              <ul className="list">
                {intelRecommendations(result).map((item) => <li key={item}>{item}</li>)}
              </ul>
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <h2>Related Scans</h2>
        <ScanTable scans={relatedScans} />
      </section>
    </div>
  );
}

function AuditLogs() {
  const { currentUser } = useAuth();
  const [logs, setLogs] = useState([]);
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (!currentUser) return undefined;

    const auditQuery = query(collection(db, 'auditLogs'), orderBy('createdAt', 'desc'));

    const unsubscribe = onSnapshot(auditQuery, (snapshot) => {
      const allLogs = snapshot.docs.map((document) => ({
        id: document.id,
        ...document.data(),
      }));

      const myLogs = allLogs.filter((log) => log.actorUid === currentUser.uid);

      setLogs(myLogs);
    });

    return unsubscribe;
  }, [currentUser]);

  const filteredLogs = logs.filter((log) => {
    const text = `${log.action} ${log.entityType} ${log.details} ${log.actorEmail}`.toLowerCase();
    return text.includes(search.toLowerCase());
  });

  return (
    <div>
      <Hero eyebrow="Accountability" title="Audit Logs" description="Track analyst actions such as scans, reports, incidents and threat intelligence lookups." />

      <section className="panel">
        <div className="table-header">
          <div>
            <h2>Activity Timeline</h2>
            <p className="muted">Your recent actions are recorded here.</p>
          </div>
          <input placeholder="Search audit logs..." value={search} onChange={(event) => setSearch(event.target.value)} />
        </div>

        <div className="audit-list">
          {filteredLogs.length === 0 && <p className="empty">No audit logs found.</p>}

          {filteredLogs.map((log) => (
            <div className="audit-item" key={log.id}>
              <div className="audit-dot"></div>
              <div className="audit-card">
                <div className="audit-title">
                  <strong>{log.action}</strong>
                  <span>{log.createdAtText || '-'}</span>
                </div>
                <p>{log.details}</p>
                <div className="audit-meta">
                  <span>Entity: {log.entityType}</span>
                  <span>Actor: {log.actorEmail}</span>
                  <span>ID: {log.entityId}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

function Settings() {
  const { currentUser, userProfile } = useAuth();

  const [backendStatus, setBackendStatus] = useState('checking');
  const [collectionCounts, setCollectionCounts] = useState({
    users: 0,
    scans: 0,
    incidents: 0,
    auditLogs: 0,
  });

  const collectionsToWatch = [
    ['users', 'Users'],
    ['scans', 'Scans'],
    ['incidents', 'Incidents'],
    ['auditLogs', 'Audit Logs'],
  ];

  useEffect(() => {
    axios.get(`${API_URL}/health`)
      .then(() => setBackendStatus('online'))
      .catch(() => setBackendStatus('offline'));
  }, []);

  useEffect(() => {
    const unsubscribers = collectionsToWatch.map(([collectionName]) => {
      return onSnapshot(collection(db, collectionName), (snapshot) => {
        setCollectionCounts((previous) => ({
          ...previous,
          [collectionName]: snapshot.size,
        }));
      });
    });

    return () => unsubscribers.forEach((unsubscribe) => unsubscribe());
  }, []);

  const totalDocuments = Object.values(collectionCounts).reduce(
    (sum, value) => sum + Number(value || 0),
    0
  );

  const systemSummary = {
    appName: 'PhishShield AI',
    version: '1.0.0-capstone',
    apiUrl: API_URL,
    backendStatus,
    firebaseProjectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || 'not configured',
    currentUser: currentUser?.email || 'not logged in',
    currentRole: userProfile?.role || 'unknown',
    accountStatus: userProfile?.status || 'unknown',
    collectionCounts,
    totalDocuments,
    generatedAt: new Date().toLocaleString(),
  };

  async function exportSystemSummary() {
    const blob = new Blob([JSON.stringify(systemSummary, null, 2)], {
      type: 'application/json',
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');

    link.href = url;
    link.download = 'phishshield-system-summary.json';
    link.click();

    URL.revokeObjectURL(url);

    await logAuditAction({
      action: 'SYSTEM_SUMMARY_EXPORTED',
      entityType: 'settings',
      entityId: 'system-summary',
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: 'Exported PhishShield AI system summary.',
    });
  }

  async function copyDeploymentChecklist() {
    const checklist = [
      'Firebase Authentication Email/Password enabled',
      'Firestore Database enabled',
      'Firestore rules published',
      'FastAPI backend running locally or deployed',
      'VITE_API_URL configured correctly',
      'URL Scanner tested',
      'Email Scanner tested',
      'Domain Analyzer tested',
      'Batch Scanner tested',
      'Reports PDF export tested',
      'Firebase Hosting ready',
    ];

    await navigator.clipboard.writeText(
      checklist.map((item, index) => `${index + 1}. ${item}`).join('\n')
    );

    await logAuditAction({
      action: 'DEPLOYMENT_CHECKLIST_COPIED',
      entityType: 'settings',
      entityId: 'deployment-checklist',
      actorEmail: currentUser?.email,
      actorUid: currentUser?.uid,
      details: 'Copied deployment checklist.',
    });

    alert('Deployment checklist copied.');
  }

  return (
    <div>
      <Hero
        eyebrow="Platform Control"
        title="Settings & System Health"
        description="Review backend health, Firebase configuration, collection counts and deployment readiness."
      />

      <div className="cards">
        <Metric title="Backend" value={backendStatus} />
        <Metric title="Documents" value={totalDocuments} />
        <Metric title="Role" value={userProfile?.role || 'unknown'} />
        <Metric title="Status" value={userProfile?.status || 'active'} />
      </div>

      <div className="grid-2">
        <section className="panel">
          <h2>System Configuration</h2>

          <div className="facts-grid">
            <Fact label="API URL" value={API_URL} />
            <Fact label="Backend Status" value={backendStatus} />
            <Fact label="Firebase Project" value={import.meta.env.VITE_FIREBASE_PROJECT_ID || 'not configured'} />
            <Fact label="Current User" value={currentUser?.email || '-'} />
            <Fact label="Current Role" value={userProfile?.role || '-'} />
            <Fact label="Account Status" value={userProfile?.status || '-'} />
          </div>
        </section>

        <section className="panel">
          <h2>Firestore Data Health</h2>

          <div className="collection-health">
            {collectionsToWatch.map(([collectionName, label]) => (
              <div className="collection-row" key={collectionName}>
                <span>{label}</span>
                <strong>{collectionCounts[collectionName] || 0}</strong>
              </div>
            ))}
          </div>
        </section>
      </div>

      <section className="panel">
        <h2>Role-Based Access Matrix</h2>

        <table>
          <thead>
            <tr>
              <th>Module</th>
              <th>Admin</th>
              <th>Analyst</th>
              <th>Viewer</th>
            </tr>
          </thead>

          <tbody>
            <AccessRow module="Dashboard" admin analyst viewer />
            <AccessRow module="URL Scanner" admin analyst />
            <AccessRow module="Email Scanner" admin analyst />
            <AccessRow module="Domain Analyzer" admin analyst />
            <AccessRow module="Batch Scanner" admin analyst />
            <AccessRow module="History" admin analyst />
            <AccessRow module="Incidents" admin analyst />
            <AccessRow module="Reports" admin analyst viewer />
            <AccessRow module="Threat Intel" admin analyst />
            <AccessRow module="Audit Logs" admin analyst />
            <AccessRow module="Model Info" admin analyst viewer />
            <AccessRow module="Users" admin />
            <AccessRow module="Settings" admin analyst />
          </tbody>
        </table>
      </section>

      <div className="grid-2">
        <section className="panel">
          <h2>Deployment Readiness</h2>

          <div className="checklist">
            <label><input type="checkbox" defaultChecked /> Firebase Auth enabled</label>
            <label><input type="checkbox" defaultChecked /> Firestore enabled</label>
            <label><input type="checkbox" defaultChecked /> Backend API tested</label>
            <label><input type="checkbox" defaultChecked /> Frontend scanner tested</label>
            <label><input type="checkbox" /> Backend deployed online</label>
            <label><input type="checkbox" /> Frontend deployed to Firebase Hosting</label>
          </div>

          <button onClick={copyDeploymentChecklist}>
            Copy Deployment Checklist
          </button>
        </section>

        <section className="panel">
          <h2>System Policy</h2>

          <ul className="list">
            <li>Suspicious URLs are analyzed using ML and lexical features.</li>
            <li>Scans are stored in Firestore for authenticated users.</li>
            <li>High-risk scans can be converted into incidents.</li>
            <li>Audit logs track important analyst actions.</li>
            <li>Real API keys must not be exposed in frontend code.</li>
          </ul>

          <button onClick={exportSystemSummary}>
            Export System Summary JSON
          </button>
        </section>
      </div>
    </div>
  );
}

function AccessRow({ module, admin, analyst, viewer }) {
  return (
    <tr>
      <td><strong>{module}</strong></td>
      <td>{admin ? <span className="access-yes">Allowed</span> : <span className="access-no">Blocked</span>}</td>
      <td>{analyst ? <span className="access-yes">Allowed</span> : <span className="access-no">Blocked</span>}</td>
      <td>{viewer ? <span className="access-yes">Allowed</span> : <span className="access-no">Blocked</span>}</td>
    </tr>
  );
}

function ModelInfo() {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    axios.get(`${API_URL}/model-info`)
      .then((response) => setInfo(response.data))
      .catch(() => setError('Unable to fetch model info. Make sure backend is running.'));
  }, []);

  return (
    <div>
      <Hero eyebrow="Machine Learning" title="Model Information" description="View Random Forest model metrics, feature count and performance." />

      {error && <p className="error">{error}</p>}

      {info && (
        <section className="panel">
          <div className="cards">
            <Metric title="Accuracy" value={`${info.accuracy}%`} />
            <Metric title="Precision" value={`${info.precision}%`} />
            <Metric title="Recall" value={`${info.recall}%`} />
            <Metric title="F1 Score" value={`${info.f1Score}%`} />
          </div>

          <h2>Model Details</h2>
          <div className="facts-grid">
            <Fact label="Model" value={info.modelName} />
            <Fact label="Dataset Rows" value={info.datasetRows} />
            <Fact label="Total Features" value={info.totalFeatures} />
          </div>

          <h2>Feature Columns</h2>
          <div className="tag-list">
            {(info.features || []).map((feature) => <span key={feature}>{feature}</span>)}
          </div>
        </section>
      )}
    </div>
  );
}

function ResultCard({ result }) {
  return (
    <section className="panel result-panel">
      <div className="result-header">
        <div>
          <p className="eyebrow">Prediction Result</p>
          <h2 className={`prediction ${result.prediction}`}>{result.prediction?.toUpperCase()}</h2>
          <p className="muted">{result.input || result.inputType}</p>
        </div>

        <div className={`risk-circle ${riskClass(result.riskScore)}`}>
          <strong>{Math.round(result.riskScore || 0)}</strong>
          <span>/100</span>
        </div>
      </div>

      <div className="facts-grid">
        <Fact label="Input Type" value={result.inputType} />
        <Fact label="Confidence" value={`${result.confidence || result.riskScore || 0}%`} />
        <Fact label="Risk Level" value={result.riskLevel} />
        <Fact label="Model Prediction" value={result.modelPrediction || result.prediction} />
      </div>

      <div className="grid-2">
        <div>
          <h3>Reasons</h3>
          <ul className="list">
            {(result.reasons || []).map((reason) => <li key={reason}>{reason}</li>)}
          </ul>
        </div>

        <div>
          <h3>Recommendations</h3>
          <ul className="list">
            {(result.recommendations || []).map((item) => <li key={item}>{item}</li>)}
          </ul>
        </div>
      </div>

      {result.features && (
        <>
          <h3>Extracted Features</h3>
          <div className="feature-grid">
            {Object.entries(result.features).map(([key, value]) => <Fact key={key} label={key} value={value} />)}
          </div>
        </>
      )}
    </section>
  );
}

function ScanTable({ scans }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Input</th>
          <th>Type</th>
          <th>Prediction</th>
          <th>Risk</th>
          <th>Risk Level</th>
          <th>Time</th>
        </tr>
      </thead>

      <tbody>
        {scans.length === 0 && (
          <tr><td colSpan="6" className="empty">No records found.</td></tr>
        )}

        {scans.map((scan, index) => (
          <tr key={scan.id || index}>
            <td className="long-text">{scan.input}</td>
            <td>{scan.inputType || 'url'}</td>
            <td><span className={`badge ${scan.prediction}`}>{scan.prediction}</span></td>
            <td>{scan.riskScore}</td>
            <td>{scan.riskLevel}</td>
            <td>{scan.createdAtText || '-'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Hero({ eyebrow, title, description }) {
  return (
    <div className="hero">
      <p>{eyebrow}</p>
      <h1>{title}</h1>
      <span>{description}</span>
    </div>
  );
}

function Metric({ title, value, danger, warning }) {
  return (
    <div className={`metric ${danger ? 'danger-card' : warning ? 'warning-card' : ''}`}>
      <p>{title}</p>
      <h2>{value}</h2>
    </div>
  );
}

function Fact({ label, value }) {
  return (
    <div className="fact">
      <span>{label}</span>
      <strong>{String(value ?? '-')}</strong>
    </div>
  );
}

function riskClass(score = 0) {
  if (score >= 86) return 'critical';
  if (score >= 61) return 'high';
  if (score >= 31) return 'medium';
  return 'low';
}

function buildIncidentTitle(scan) {
  if (scan.prediction === 'phishing') {
    return `Phishing ${scan.inputType || 'URL'} Detected`;
  }

  if (scan.prediction === 'suspicious') {
    return `Suspicious ${scan.inputType || 'Input'} Requires Review`;
  }

  return 'Security Review Required';
}

function severityFromRisk(riskScore) {
  const score = Number(riskScore || 0);
  if (score >= 86) return 'critical';
  if (score >= 61) return 'high';
  if (score >= 31) return 'medium';
  return 'low';
}

function filterByReportRange(items, range) {
  if (range === 'all') return items;

  const now = Date.now();
  const oneDay = 24 * 60 * 60 * 1000;

  const limit = range === 'today'
    ? oneDay
    : range === '7days'
      ? 7 * oneDay
      : 30 * oneDay;

  return items.filter((item) => {
    const time = getItemTime(item);
    if (!time) return true;
    return now - time <= limit;
  });
}

function getItemTime(item) {
  if (item.createdAt?.toDate) return item.createdAt.toDate().getTime();

  if (item.createdAtText) {
    const parsed = new Date(item.createdAtText).getTime();
    return Number.isNaN(parsed) ? null : parsed;
  }

  return null;
}

function reportRangeLabel(range) {
  if (range === 'today') return 'Today';
  if (range === '7days') return 'Last 7 Days';
  if (range === '30days') return 'Last 30 Days';
  return 'All Time';
}

function getReportRecommendations({ phishingCount, suspiciousCount, highRiskCount, openIncidents }) {
  const recommendations = [];

  if (phishingCount > 0) {
    recommendations.push('Review all phishing detections and ensure malicious URLs are blocked.');
  }

  if (suspiciousCount > 0) {
    recommendations.push('Manually verify suspicious URLs and domains before allowing access.');
  }

  if (highRiskCount > 0) {
    recommendations.push('Create incidents for high-risk scans and document investigation steps.');
  }

  if (openIncidents > 0) {
    recommendations.push('Prioritize open incidents and close them after containment and validation.');
  }

  if (recommendations.length === 0) {
    recommendations.push('No major phishing activity detected. Continue monitoring and scanning suspicious inputs.');
  }

  recommendations.push('Regularly update the training dataset with new phishing samples.');

  return recommendations;
}

function downloadCsv(filename, rows, fields) {
  const header = fields.join(',');
  const body = rows.map((row) => fields.map((field) => csvEscape(row[field])).join(',')).join('\n');

  const blob = new Blob([`${header}\n${body}`], {
    type: 'text/csv;charset=utf-8;',
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function csvEscape(value) {
  if (value === undefined || value === null) return '""';
  return `"${String(value).replaceAll('"', '""')}"`;
}

function enrichIndicator(type, value, relatedCount) {
  const hit = LOCAL_INTEL_DB[type]?.[value];

  if (hit) {
    return {
      indicator: value,
      type,
      verdict: hit.verdict,
      score: Math.min(100, hit.score + Math.min(relatedCount * 2, 5)),
      confidence: hit.confidence,
      tags: hit.tags,
      description: hit.description,
      relatedCount,
    };
  }

  const score = relatedCount > 0 ? 55 : 18;

  return {
    indicator: value,
    type,
    verdict: relatedCount > 0 ? 'Suspicious' : 'Low Risk',
    score,
    confidence: relatedCount > 0 ? 'Medium' : 'Low',
    tags: relatedCount > 0 ? ['seen-in-scans', 'requires-review'] : ['no-local-hit'],
    description: relatedCount > 0
      ? 'Indicator was not found in the local intelligence database but appears in your scan history.'
      : 'No local malicious intelligence found for this indicator.',
    relatedCount,
  };
}

function validateIndicator(type, value) {
  if (type === 'ip') {
    const ipRegex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    return ipRegex.test(value)
      ? { valid: true }
      : { valid: false, message: 'Enter a valid IPv4 address.' };
  }

  if (type === 'domain') {
    const domainRegex = /^[a-z0-9.-]+\.[a-z]{2,}$/i;
    return domainRegex.test(value)
      ? { valid: true }
      : { valid: false, message: 'Enter a valid domain.' };
  }

  if (type === 'url') {
    return value.startsWith('http://') || value.startsWith('https://')
      ? { valid: true }
      : { valid: false, message: 'Enter a valid URL starting with http:// or https://.' };
  }

  if (type === 'hash') {
    const hashRegex = /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i;
    return hashRegex.test(value)
      ? { valid: true }
      : { valid: false, message: 'Enter a valid MD5, SHA1 or SHA256 hash.' };
  }

  return { valid: false, message: 'Unknown indicator type.' };
}

function placeholderForIndicator(type) {
  if (type === 'ip') return 'Example: 45.67.89.10';
  if (type === 'url') return 'Example: http://secure-paypal-login.example.com';
  if (type === 'hash') return 'Example MD5: 44d88612fea8a8f36de82e1278abb02f';
  return 'Example: secure-paypal-login.example.com';
}

function intelRecommendations(result) {
  if (result.score >= 85) {
    return [
      'Block this indicator in browser, proxy or firewall controls.',
      'Search scan history for related activity.',
      'Create or update an incident if user exposure is suspected.',
      'Add this IOC to monitoring and training dataset.',
    ];
  }

  if (result.score >= 50) {
    return [
      'Review related scans and context manually.',
      'Monitor for repeated appearances of this indicator.',
      'Escalate if it appears in phishing emails or high-risk scans.',
    ];
  }

  return [
    'No immediate blocking action required.',
    'Continue monitoring for future appearances.',
    'Re-check if new phishing evidence is found.',
  ];
}
