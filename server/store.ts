import fs from 'fs';
import path from 'path';
import { createInitialDemoWorkspace } from '../src/shared/demoData';
import type {
  DataMode,
  SentinelDatabase,
  WorkspaceStoreSlice,
} from '../src/shared/types';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'sentinel-store.json');

function createEmptyLiveWorkspace(): WorkspaceStoreSlice {
  return {
    organization: {
      name: '',
      industry: '',
      country: 'India',
      dpoName: '',
      dpoEmail: '',
      scopeNotes: '',
      updatedAt: new Date().toISOString(),
    },
    assets: [],
    audits: [],
    remediations: {},
    reports: [],
  };
}

function createDefaultDatabase(): SentinelDatabase {
  return {
    version: 1,
    live: createEmptyLiveWorkspace(),
    demo: createInitialDemoWorkspace(),
  };
}

let cachedDb: SentinelDatabase | null = null;

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function loadDatabase(): SentinelDatabase {
  if (cachedDb) return cachedDb;
  ensureDataDir();

  if (fs.existsSync(STORE_PATH)) {
    try {
      const raw = fs.readFileSync(STORE_PATH, 'utf8');
      const parsed = JSON.parse(raw) as Partial<SentinelDatabase>;
      if (parsed && parsed.live && parsed.demo) {
        cachedDb = {
          version: 1,
          live: {
            organization: parsed.live.organization ?? createEmptyLiveWorkspace().organization,
            assets: Array.isArray(parsed.live.assets) ? parsed.live.assets : [],
            audits: Array.isArray(parsed.live.audits) ? parsed.live.audits : [],
            remediations: parsed.live.remediations ?? {},
            reports: Array.isArray(parsed.live.reports) ? parsed.live.reports : [],
          },
          demo: {
            organization: parsed.demo.organization ?? createInitialDemoWorkspace().organization,
            assets: Array.isArray(parsed.demo.assets) ? parsed.demo.assets : [],
            audits: Array.isArray(parsed.demo.audits) ? parsed.demo.audits : [],
            remediations: parsed.demo.remediations ?? {},
            reports: Array.isArray(parsed.demo.reports) ? parsed.demo.reports : [],
          },
        };
        return cachedDb;
      }
    } catch {
      // Fall back to fresh DB if file is corrupted; preserve corrupt copy for safety
      const backup = path.resolve(DATA_DIR, `sentinel-store.corrupt-${Date.now()}.json`);
      try {
        fs.copyFileSync(STORE_PATH, backup);
      } catch {
        // Ignore backup error
      }
    }
  }

  cachedDb = createDefaultDatabase();
  saveDatabase(cachedDb);
  return cachedDb;
}

export function saveDatabase(db: SentinelDatabase): void {
  ensureDataDir();
  cachedDb = db;
  const tempPath = path.resolve(DATA_DIR, `.sentinel-store.${process.pid}.${Date.now()}.tmp`);
  const payload = JSON.stringify(db, null, 2);
  fs.writeFileSync(tempPath, payload, 'utf8');
  fs.renameSync(tempPath, STORE_PATH);
}

export function getSlice(mode: DataMode): WorkspaceStoreSlice {
  const db = loadDatabase();
  return mode === 'demo' ? db.demo : db.live;
}

export function resetDemoSlice(): WorkspaceStoreSlice {
  const db = loadDatabase();
  db.demo = createInitialDemoWorkspace();
  saveDatabase(db);
  return db.demo;
}
