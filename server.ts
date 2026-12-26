import 'dotenv/config';
import crypto from 'crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import path from 'path';
import { z } from 'zod';
import { parseConfigContent } from './src/shared/parsers';
import { runDeterministicAudit } from './src/shared/rules';
import { AUDIT_CATEGORIES } from './src/shared/types';
import type {
  AssetRecord,
  AuditCategoryId,
  DataMode,
  ParsedConfigFile,
  RemediationHistoryEntry,
  RemediationRecord,
} from './src/shared/types';
import {
  GeminiUnavailableError,
  generateExecutiveSummary,
  generateFindingExplanation,
  isGeminiConfigured,
} from './server/gemini';
import { getSlice, loadDatabase, resetDemoSlice, saveDatabase } from './server/store';

const app = express();
const PORT = Number(process.env.PORT) || 3000;

// Basic security and language headers for responses
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Language', 'en');
  next();
});

app.use(express.json({ limit: '6mb' }));

// Safe memory-buffered file upload (never writes untrusted uploads to disk)
const ALLOWED_EXT = new Set(['.json', '.csv', '.txt', '.ini', '.conf', '.cfg']);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 2 * 1024 * 1024, // 2 MB max per file
    files: 10,
  },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!ALLOWED_EXT.has(ext)) {
      cb(new Error(`Unsupported file extension "${ext || 'none'}". Upload .json, .csv, or .txt files.`));
      return;
    }
    cb(null, true);
  },
});

const DataModeSchema = z.enum(['live', 'demo']).default('live');

const OrgUpdateSchema = z.object({
  mode: DataModeSchema,
  name: z.string().trim().max(160),
  industry: z.string().trim().max(120).optional().default(''),
  country: z.string().trim().max(80).optional().default('India'),
  dpoName: z.string().trim().max(120).optional().default(''),
  dpoEmail: z.union([z.string().trim().email().max(160), z.literal('')]).optional().default(''),
  scopeNotes: z.string().trim().max(1200).optional().default(''),
});

const AssetCreateSchema = z.object({
  mode: DataModeSchema,
  name: z.string().trim().min(1).max(120),
  type: z.enum([
    'Cloud Account',
    'Server / Host',
    'Database',
    'Identity Provider',
    'Storage Bucket',
    'Network Gateway',
    'Third-Party Processor',
    'Application Service',
  ]),
  environment: z.enum(['Production', 'Staging', 'Development', 'Corporate']),
  owner: z.string().trim().max(120).optional().default(''),
  riskLevel: z.enum(['Critical', 'High', 'Medium', 'Low', 'Unknown']).optional().default('Unknown'),
});

const VALID_CATEGORIES = new Set<AuditCategoryId>(AUDIT_CATEGORIES.map((c) => c.id));

const RunAuditSchema = z.object({
  title: z.string().trim().min(2).max(180),
  scopeDescription: z.string().trim().max(1200).optional().default(''),
  selectedCategories: z
    .array(z.string())
    .min(1)
    .transform((cats) => cats.filter((c): c is AuditCategoryId => VALID_CATEGORIES.has(c as AuditCategoryId))),
  files: z
    .array(
      z.object({
        id: z.string().max(100),
        fileName: z.string().max(140),
        fileType: z.enum(['json', 'csv', 'txt']),
        sizeBytes: z.number().int().nonnegative().max(2 * 1024 * 1024),
        uploadedAt: z.string(),
        fields: z.record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.null()])),
        previewRows: z.array(
          z.object({
            key: z.string(),
            value: z.string(),
            source: z.string(),
          })
        ),
        sanitizedExcerpt: z.string().max(2000),
        detectedCategories: z.array(z.string()),
        parseWarnings: z.array(z.string()),
        untrustedInputFlags: z.array(z.string()),
        inferredAssets: z.array(
          z.object({
            name: z.string(),
            type: z.enum([
              'Cloud Account',
              'Server / Host',
              'Database',
              'Identity Provider',
              'Storage Bucket',
              'Network Gateway',
              'Third-Party Processor',
              'Application Service',
            ]),
            environment: z.enum(['Production', 'Staging', 'Development', 'Corporate']),
          })
        ),
      })
    )
    .min(1)
    .max(10),
});

const RemediationUpdateSchema = z.object({
  mode: DataModeSchema,
  status: z.enum(['Open', 'In progress', 'Resolved', 'Accepted risk']).optional(),
  owner: z.string().trim().max(120).optional(),
  dueDate: z.string().trim().max(32).optional(),
  priority: z.enum(['Critical', 'High', 'Medium', 'Low']).optional(),
  resolutionNotes: z.string().trim().max(2000).optional(),
  note: z.string().trim().max(500).optional(),
});

const ReportLogSchema = z.object({
  mode: DataModeSchema,
  auditId: z.string().trim().min(1).max(100),
  formatSummary: z.string().trim().min(1).max(60),
});

function parseMode(raw: unknown): DataMode {
  return raw === 'demo' ? 'demo' : 'live';
}

// Health & capabilities endpoint
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    aiConfigured: isGeminiConfigured(),
    timestamp: new Date().toISOString(),
  });
});

// Get entire workspace state for a specific mode (strictly isolated live vs demo)
app.get('/api/workspace', (req, res) => {
  const mode = parseMode(req.query.mode);
  const slice = getSlice(mode);
  res.json({
    mode,
    aiConfigured: isGeminiConfigured(),
    ...slice,
  });
});

// Reset demonstration workspace back to clean deterministic seed
app.post('/api/demo/reset', (_req, res) => {
  const demo = resetDemoSlice();
  res.json({ mode: 'demo', aiConfigured: isGeminiConfigured(), ...demo });
});

// Update organization profile
app.put('/api/organization', (req, res) => {
  const parsed = OrgUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid organization details.', details: parsed.error.flatten() });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  slice.organization = {
    name: parsed.data.name,
    industry: parsed.data.industry,
    country: parsed.data.country,
    dpoName: parsed.data.dpoName,
    dpoEmail: parsed.data.dpoEmail,
    scopeNotes: parsed.data.scopeNotes,
    updatedAt: new Date().toISOString(),
  };
  saveDatabase(db);
  res.json({ organization: slice.organization });
});

// Assets CRUD
app.post('/api/assets', (req, res) => {
  const parsed = AssetCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid asset payload.', details: parsed.error.flatten() });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  const newAsset: AssetRecord = {
    id: `AST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    name: parsed.data.name,
    type: parsed.data.type,
    environment: parsed.data.environment,
    owner: parsed.data.owner,
    riskLevel: parsed.data.riskLevel,
    lastAssessedAt: new Date().toISOString(),
  };
  slice.assets.unshift(newAsset);
  saveDatabase(db);
  res.status(201).json({ asset: newAsset });
});

app.delete('/api/assets/:id', (req, res) => {
  const mode = parseMode(req.query.mode);
  const db = loadDatabase();
  const slice = mode === 'demo' ? db.demo : db.live;
  const before = slice.assets.length;
  slice.assets = slice.assets.filter((a) => a.id !== req.params.id);
  if (slice.assets.length === before) {
    res.status(404).json({ error: 'Asset not found.' });
    return;
  }
  saveDatabase(db);
  res.json({ ok: true });
});

// Safe configuration upload & parse preview (before running audit)
app.post('/api/audits/parse-preview', upload.array('files', 10), (req, res) => {
  const uploadedFiles = req.files as Express.Multer.File[] | undefined;
  if (!uploadedFiles || uploadedFiles.length === 0) {
    res.status(400).json({ error: 'No files were uploaded. Please select one or more .json, .csv, or .txt files.' });
    return;
  }

  const parsedFiles: ParsedConfigFile[] = [];
  const errors: string[] = [];

  for (const file of uploadedFiles) {
    const content = file.buffer.toString('utf8');
    const result = parseConfigContent(
      file.originalname,
      content,
      `FIL-${crypto.randomUUID().slice(0, 8).toUpperCase()}`
    );
    if (result.error) {
      errors.push(result.error);
    } else if (result.parsed) {
      parsedFiles.push(result.parsed);
    }
  }

  if (parsedFiles.length === 0 && errors.length > 0) {
    res.status(400).json({ error: errors[0], errors });
    return;
  }

  res.json({ parsedFiles, errors });
});

// Run real deterministic security audit strictly in LIVE workspace
app.post('/api/audits/run', (req, res) => {
  const parsed = RunAuditSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid audit submission.', details: parsed.error.flatten() });
    return;
  }
  if (parsed.data.selectedCategories.length === 0) {
    res.status(400).json({ error: 'Select at least one valid audit category.' });
    return;
  }

  const db = loadDatabase();
  const slice = db.live; // Real user audits always go to live slice; never mix with demo!
  const auditId = `AUD-${new Date().getFullYear()}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;

  // Merge newly inferred assets into live asset inventory
  const existingNames = new Set(slice.assets.map((a) => a.name.toLowerCase()));
  const runAssets: AssetRecord[] = [];
  for (const f of parsed.data.files) {
    for (const inf of f.inferredAssets) {
      const key = inf.name.toLowerCase();
      if (!existingNames.has(key)) {
        existingNames.add(key);
        const created: AssetRecord = {
          id: `AST-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
          name: inf.name,
          type: inf.type,
          environment: inf.environment,
          owner: slice.organization.dpoName || 'Unassigned',
          sourceFile: f.fileName,
          lastAssessedAt: new Date().toISOString(),
          riskLevel: 'Unknown',
        };
        slice.assets.unshift(created);
        runAssets.push(created);
      } else {
        const match = slice.assets.find((a) => a.name.toLowerCase() === key);
        if (match) {
          match.lastAssessedAt = new Date().toISOString();
          runAssets.push(match);
        }
      }
    }
  }

  const audit = runDeterministicAudit({
    auditId,
    title: parsed.data.title,
    organization: {
      ...slice.organization,
      name: slice.organization.name || 'Unnamed Organization',
    },
    scopeDescription:
      parsed.data.scopeDescription ||
      `Configuration review across ${parsed.data.files.length} uploaded file(s) covering ${parsed.data.selectedCategories.length} selected audit category/categories.`,
    selectedCategories: parsed.data.selectedCategories,
    files: parsed.data.files as ParsedConfigFile[],
    assets: runAssets.length > 0 ? runAssets : slice.assets,
    isDemo: false,
  });

  // Update asset risk levels conservatively based on highest finding severity in this run
  const sevRank: Record<string, number> = { Critical: 4, High: 3, Medium: 2, Low: 1, Unknown: 0 };
  const topSev = audit.findings[0]?.severity ?? 'Low';
  for (const a of runAssets) {
    if (audit.findings.length === 0) {
      a.riskLevel = a.riskLevel === 'Unknown' ? 'Low' : a.riskLevel;
    } else if (sevRank[topSev] > sevRank[a.riskLevel]) {
      a.riskLevel = topSev;
    }
  }

  // Ensure finding IDs are unique globally across multiple live audit runs
  const idMap = new Map<string, string>();
  const shortRun = auditId.split('-').pop() ?? 'RUN';
  for (const f of audit.findings) {
    const uniqueId = `${f.id}-${shortRun}`;
    idMap.set(f.id, uniqueId);
    f.id = uniqueId;
  }
  for (const r of audit.ruleResults) {
    if (idMap.has(r.id)) r.id = idMap.get(r.id)!;
  }
  for (const c of audit.complianceEvaluations) {
    c.linkedFindingIds = c.linkedFindingIds.map((id) => idMap.get(id) ?? id);
  }

  // Create remediation entries for every detected finding
  const now = new Date().toISOString();
  for (const f of audit.findings) {
    const defaultDue = new Date();
    defaultDue.setDate(defaultDue.getDate() + (f.severity === 'Critical' ? 7 : f.severity === 'High' ? 21 : 45));
    const rec: RemediationRecord = {
      findingId: f.id,
      auditId: audit.id,
      priority: f.severity,
      suggestedAction: f.recommendedRemediation,
      owner: '',
      status: 'Open',
      dueDate: defaultDue.toISOString().slice(0, 10),
      resolutionNotes: '',
      updatedAt: now,
      history: [
        {
          id: `HIS-${crypto.randomUUID().slice(0, 8)}`,
          timestamp: now,
          field: 'created',
          previousValue: '',
          newValue: 'Open',
          note: `Generated from audit ${audit.id}`,
        },
      ],
    };
    slice.remediations[f.id] = rec;
  }

  slice.audits.unshift(audit);
  saveDatabase(db);
  res.status(201).json({ audit, assets: slice.assets, remediations: slice.remediations });
});

// Delete a live audit run
app.delete('/api/audits/:id', (req, res) => {
  const mode = parseMode(req.query.mode);
  if (mode === 'demo') {
    res.status(400).json({ error: 'Use Reset Demo to restore demonstration data.' });
    return;
  }
  const db = loadDatabase();
  const audit = db.live.audits.find((a) => a.id === req.params.id);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }
  for (const f of audit.findings) {
    delete db.live.remediations[f.id];
  }
  db.live.audits = db.live.audits.filter((a) => a.id !== req.params.id);
  db.live.reports = db.live.reports.filter((r) => r.auditId !== req.params.id);
  saveDatabase(db);
  res.json({ ok: true });
});

// Update remediation status/owner/notes/dueDate/priority with immutable history log
app.patch('/api/remediations/:findingId', (req, res) => {
  const parsed = RemediationUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid remediation update.', details: parsed.error.flatten() });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  const record = slice.remediations[req.params.findingId];
  if (!record) {
    res.status(404).json({ error: 'Remediation item not found.' });
    return;
  }

  const now = new Date().toISOString();
  const pushHistory = (field: RemediationHistoryEntry['field'], prev: string, next: string, note?: string) => {
    if (prev === next) return;
    record.history.unshift({
      id: `HIS-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: now,
      field,
      previousValue: prev,
      newValue: next,
      note,
    });
  };

  if (parsed.data.status !== undefined && parsed.data.status !== record.status) {
    pushHistory('status', record.status, parsed.data.status, parsed.data.note);
    record.status = parsed.data.status;
  }
  if (parsed.data.owner !== undefined && parsed.data.owner !== record.owner) {
    pushHistory('owner', record.owner || 'Unassigned', parsed.data.owner || 'Unassigned', parsed.data.note);
    record.owner = parsed.data.owner;
  }
  if (parsed.data.dueDate !== undefined && parsed.data.dueDate !== record.dueDate) {
    pushHistory('dueDate', record.dueDate || 'None', parsed.data.dueDate || 'None', parsed.data.note);
    record.dueDate = parsed.data.dueDate;
  }
  if (parsed.data.priority !== undefined && parsed.data.priority !== record.priority) {
    pushHistory('priority', record.priority, parsed.data.priority, parsed.data.note);
    record.priority = parsed.data.priority;
  }
  if (parsed.data.resolutionNotes !== undefined && parsed.data.resolutionNotes !== record.resolutionNotes) {
    pushHistory('notes', record.resolutionNotes ? 'Previous note' : 'Empty', 'Updated note', parsed.data.resolutionNotes.slice(0, 140));
    record.resolutionNotes = parsed.data.resolutionNotes;
  }

  record.updatedAt = now;
  saveDatabase(db);
  res.json({ remediation: record });
});

// Log exported report snapshot into history
app.post('/api/reports', (req, res) => {
  const parsed = ReportLogSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid report record.' });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  const audit = slice.audits.find((a) => a.id === parsed.data.auditId);
  if (!audit) {
    res.status(404).json({ error: 'Audit run not found for report export.' });
    return;
  }
  const snapshot = {
    id: `RPT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    auditId: audit.id,
    auditTitle: audit.title,
    organizationName: slice.organization.name || audit.organizationSnapshot.name || 'Unnamed Organization',
    generatedAt: new Date().toISOString(),
    isDemo: audit.isDemo,
    formatSummary: parsed.data.formatSummary,
    criticalCount: audit.metrics.criticalCount,
    highCount: audit.metrics.highCount,
    technicalPostureScore: audit.metrics.technicalPostureScore,
    evidenceCoveragePercent: audit.metrics.evidenceCoveragePercent,
  };
  slice.reports.unshift(snapshot);
  saveDatabase(db);
  res.status(201).json({ report: snapshot });
});

// Gemini AI: Explain specific finding with contextual remediation
app.post('/api/ai/explain-finding', async (req, res) => {
  const schema = z.object({
    mode: DataModeSchema,
    auditId: z.string().min(1),
    findingId: z.string().min(1),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid finding AI request.' });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  const audit = slice.audits.find((a) => a.id === parsed.data.auditId);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }
  const finding = audit.findings.find((f) => f.id === parsed.data.findingId);
  if (!finding) {
    res.status(404).json({ error: 'Finding not found.' });
    return;
  }
  try {
    const explanation = await generateFindingExplanation(finding, audit.findings);
    finding.aiExplanation = explanation;
    const ruleRef = audit.ruleResults.find((r) => r.id === finding.id);
    if (ruleRef) ruleRef.aiExplanation = explanation;
    saveDatabase(db);
    res.json({ explanation });
  } catch (err) {
    if (err instanceof GeminiUnavailableError) {
      res.status(err.statusCode).json({ error: err.message, deterministicOnly: true });
      return;
    }
    res.status(502).json({ error: 'AI explanation service encountered an error. Deterministic finding data remains intact.', deterministicOnly: true });
  }
});

// Gemini AI: Generate audit-wide executive summary & cross-finding relationships
app.post('/api/ai/executive-summary', async (req, res) => {
  const schema = z.object({
    mode: DataModeSchema,
    auditId: z.string().min(1),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid executive summary request.' });
    return;
  }
  const db = loadDatabase();
  const slice = parsed.data.mode === 'demo' ? db.demo : db.live;
  const audit = slice.audits.find((a) => a.id === parsed.data.auditId);
  if (!audit) {
    res.status(404).json({ error: 'Audit not found.' });
    return;
  }
  try {
    const executiveSummary = await generateExecutiveSummary(audit);
    audit.aiExecutiveSummary = executiveSummary;
    saveDatabase(db);
    res.json({ executiveSummary });
  } catch (err) {
    if (err instanceof GeminiUnavailableError) {
      res.status(err.statusCode).json({ error: err.message, deterministicOnly: true });
      return;
    }
    res.status(502).json({ error: 'AI executive summary failed. You can still generate complete deterministic PDF/CSV reports.', deterministicOnly: true });
  }
});

// Multer & global error handler
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(400).json({ error: 'File exceeds the 2 MB maximum allowed size.' });
      return;
    }
    res.status(400).json({ error: `Upload error: ${err.message}` });
    return;
  }
  if (err && err.message) {
    res.status(400).json({ error: err.message });
    return;
  }
  res.status(500).json({ error: 'Unexpected server error.' });
});

async function start() {
  // Ensure DB initializes cleanly at startup
  loadDatabase();

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Sentinel AI server running on http://0.0.0.0:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start Sentinel AI server:', err);
  process.exit(1);
});
