import { useEffect, useState } from 'react';
import { Plus, Save, Trash2 } from 'lucide-react';
import type { AssetRecord, DataMode, OrganizationProfile } from '../shared/types';
import { createAsset, deleteAsset, saveOrganization } from '../lib/api';
import { SeverityText } from './StatusText';

interface OrganizationAssetsViewProps {
  mode: DataMode;
  organization: OrganizationProfile;
  assets: AssetRecord[];
  onOrgUpdated: (org: OrganizationProfile) => void;
  onAssetCreated: (asset: AssetRecord) => void;
  onAssetDeleted: (assetId: string) => void;
}

export function OrganizationAssetsView({
  mode,
  organization,
  assets,
  onOrgUpdated,
  onAssetCreated,
  onAssetDeleted,
}: OrganizationAssetsViewProps) {
  const [orgForm, setOrgForm] = useState({
    name: organization.name,
    industry: organization.industry,
    country: organization.country,
    dpoName: organization.dpoName,
    dpoEmail: organization.dpoEmail,
    scopeNotes: organization.scopeNotes,
  });
  const [savingOrg, setSavingOrg] = useState(false);
  const [orgNotice, setOrgNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [assetForm, setAssetForm] = useState({
    name: '',
    type: 'Server / Host' as AssetRecord['type'],
    environment: 'Production' as AssetRecord['environment'],
    owner: '',
    riskLevel: 'Unknown' as AssetRecord['riskLevel'],
  });
  const [addingAsset, setAddingAsset] = useState(false);

  useEffect(() => {
    setOrgForm({
      name: organization.name,
      industry: organization.industry,
      country: organization.country,
      dpoName: organization.dpoName,
      dpoEmail: organization.dpoEmail,
      scopeNotes: organization.scopeNotes,
    });
  }, [organization]);

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setOrgNotice(null);
    setSavingOrg(true);
    try {
      const res = await saveOrganization(mode, orgForm);
      onOrgUpdated(res.organization);
      setOrgNotice('Organization profile saved.');
      setTimeout(() => setOrgNotice(null), 3000);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save organization profile.');
    } finally {
      setSavingOrg(false);
    }
  };

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assetForm.name.trim()) return;
    setErrorMsg(null);
    setAddingAsset(true);
    try {
      const res = await createAsset(mode, {
        ...assetForm,
        name: assetForm.name.trim(),
      });
      onAssetCreated(res.asset);
      setAssetForm({
        name: '',
        type: 'Server / Host',
        environment: 'Production',
        owner: '',
        riskLevel: 'Unknown',
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not add asset.');
    } finally {
      setAddingAsset(false);
    }
  };

  const handleDeleteAsset = async (id: string) => {
    try {
      await deleteAsset(mode, id);
      onAssetDeleted(id);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not delete asset.');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-mono text-slate-400">
          {mode === 'demo' ? 'DEMONSTRATION DATA' : 'LIVE WORKSPACE'}
        </p>
        <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
          Organization Profile &amp; Asset Inventory
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Details saved here appear automatically inside generated PDF reports and compliance registers.
        </p>
      </div>

      {errorMsg && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}
      {orgNotice && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {orgNotice}
        </div>
      )}

      {/* Organization Form */}
      <form
        onSubmit={(e) => void handleSaveOrg(e)}
        className="rounded-lg border border-slate-800 bg-[#0B1220] p-6 space-y-5"
      >
        <h2 className="font-display text-base font-semibold text-slate-100">Organization Profile</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Organization Name</label>
            <input
              type="text"
              value={orgForm.name}
              onChange={(e) => setOrgForm((p) => ({ ...p, name: e.target.value }))}
              placeholder="e.g., Acme FinTech Pvt. Ltd."
              className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Industry Sector</label>
            <input
              type="text"
              value={orgForm.industry}
              onChange={(e) => setOrgForm((p) => ({ ...p, industry: e.target.value }))}
              placeholder="e.g., Financial Services"
              className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Country / Jurisdiction</label>
            <input
              type="text"
              value={orgForm.country}
              onChange={(e) => setOrgForm((p) => ({ ...p, country: e.target.value }))}
              className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">DPO / Security Contact</label>
            <input
              type="text"
              value={orgForm.dpoName}
              onChange={(e) => setOrgForm((p) => ({ ...p, dpoName: e.target.value }))}
              placeholder="Full name"
              className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">DPO Email</label>
            <input
              type="email"
              value={orgForm.dpoEmail}
              onChange={(e) => setOrgForm((p) => ({ ...p, dpoEmail: e.target.value }))}
              placeholder="dpo@company.example"
              className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>
        <div>
          <label className="block text-xs text-slate-400 mb-1">Audit Scope Notes</label>
          <textarea
            rows={2}
            value={orgForm.scopeNotes}
            onChange={(e) => setOrgForm((p) => ({ ...p, scopeNotes: e.target.value }))}
            className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none resize-none"
          />
        </div>
        <button
          type="submit"
          disabled={savingOrg}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 rounded-md cursor-pointer"
        >
          <Save className="h-3.5 w-3.5" />
          {savingOrg ? 'Saving...' : 'Save Organization Profile'}
        </button>
      </form>

      {/* Asset Inventory */}
      <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="font-display text-base font-semibold text-slate-100">
            Asset Inventory ({assets.length})
          </h2>
        </div>

        <form onSubmit={(e) => void handleAddAsset(e)} className="p-5 border-b border-slate-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 bg-[#080E1A]">
          <input
            type="text"
            placeholder="Asset name / hostname"
            value={assetForm.name}
            onChange={(e) => setAssetForm((p) => ({ ...p, name: e.target.value }))}
            className="rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none"
          />
          <select
            aria-label="Asset type"
            value={assetForm.type}
            onChange={(e) => setAssetForm((p) => ({ ...p, type: e.target.value as AssetRecord['type'] }))}
            className="rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
          >
            <option value="Cloud Account">Cloud Account</option>
            <option value="Server / Host">Server / Host</option>
            <option value="Database">Database</option>
            <option value="Identity Provider">Identity Provider</option>
            <option value="Storage Bucket">Storage Bucket</option>
            <option value="Network Gateway">Network Gateway</option>
            <option value="Third-Party Processor">Third-Party Processor</option>
            <option value="Application Service">Application Service</option>
          </select>
          <select
            aria-label="Asset environment"
            value={assetForm.environment}
            onChange={(e) => setAssetForm((p) => ({ ...p, environment: e.target.value as AssetRecord['environment'] }))}
            className="rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
          >
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Development">Development</option>
            <option value="Corporate">Corporate</option>
          </select>
          <input
            type="text"
            placeholder="Owner team"
            value={assetForm.owner}
            onChange={(e) => setAssetForm((p) => ({ ...p, owner: e.target.value }))}
            className="rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none"
          />
          <button
            type="submit"
            disabled={addingAsset || !assetForm.name.trim()}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-45 rounded-md cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Asset
          </button>
        </form>

        {assets.length === 0 ? (
          <p className="px-6 py-6 text-xs text-slate-500">
            No assets registered yet. Assets are added automatically when you upload configuration snapshots or via the form above.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Asset</th>
                  <th className="px-4 py-3 font-medium">Type</th>
                  <th className="px-4 py-3 font-medium">Environment</th>
                  <th className="px-4 py-3 font-medium">Owner</th>
                  <th className="px-4 py-3 font-medium">Risk</th>
                  <th className="px-6 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {assets.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-800/25">
                    <td className="px-6 py-3">
                      <p className="font-medium text-slate-100">{a.name}</p>
                      {a.sourceFile && <p className="text-[11px] font-mono text-slate-500">{a.sourceFile}</p>}
                    </td>
                    <td className="px-4 py-3 text-slate-300 whitespace-nowrap">{a.type}</td>
                    <td className="px-4 py-3 text-slate-400 whitespace-nowrap">{a.environment}</td>
                    <td className="px-4 py-3 text-slate-400 whitespace-nowrap">{a.owner || 'Unassigned'}</td>
                    <td className="px-4 py-3"><SeverityText severity={a.riskLevel} /></td>
                    <td className="px-6 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => void handleDeleteAsset(a.id)}
                        className="p-1.5 text-slate-500 hover:text-rose-400 transition-colors cursor-pointer"
                        aria-label={`Delete ${a.name}`}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
