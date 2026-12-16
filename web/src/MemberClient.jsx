import { useMutationGuard } from "./useMutationGuard";
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { ArrowRight, BookOpen, Boxes, CheckCircle2, Cpu, Download, FolderOpen, Gauge, KeyRound, LogOut, Menu, Network, Pause, Play, RefreshCw, Upload, X } from "lucide-react";
import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigate } from "react-router-dom";

import { api } from "./api";
import { MyPersonalAccess } from "./PersonalAccess";
import MemberConnectionSetup from "./MemberConnectionSetup";
import { pausePairingResume } from "./MemberPairing";
import { connectionError } from "./memberConnectionModel";
import { usePageRefresh } from "./usePageRefresh";
import { DATA_REFRESH_EVENT, watchPageReturn } from "./freshness";
import { HelpCenter, rememberHelpReturn } from "./HelpSystem";
import { mutateAndRecover, operationActions, operationLabel, collectionProgress, requiresUnitCount, validateUnitCount } from "./memberClientModel";
import { contributionScope, contributionNotFound, loadContributionCheckpoints, saveContributionCheckpoints, readContributionOriginal, submitContribution } from "./memberContributionCheckpoint";
import "./memberClient.css";

const ClusterInsights = lazy(() => import("./ClusterInsights"));
const JobDetail = lazy(() => import("./JobDetail"));
const bytes = (value) => value == null || !Number.isFinite(Number(value)) ? "未知" : Number(value) < 1024 * 1024
  ? `${(Number(value) / 1024).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} KiB`
  : `${(Number(value) / 1024 / 1024).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} MiB`;
const sessionActor = (session) => session?.actor || {};
const previewOf = (value) => value?.preview || {};
const errorMessage = (error) => error.status === 401 ? "个人登录已失效，请重新连接中心。" : error.message;

function MemberBrand() {
  return <Link className="brand brand-compact" to="/app/submit"><span className="brand-mark"><Network size={18} /></span><span><strong>RCN 成员客户端</strong><small>科研任务与我的计算节点</small></span></Link>;
}

export default function MemberClient({ capabilities }) {
  const [session, setSession] = useState(null);
  const [error, setError] = useState("");
  const [navOpen, setNavOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const sessionRevision = useRef(0);
  const navigate = useNavigate();
  const location = useLocation();
  const mutation = useMutationGuard();
  const refreshSession = usePageRefresh(async ({ signal, isCurrent }) => {
    const revision = sessionRevision.current;
    try {
      const value = await api("/local/v1/session", { signal });
      if (isCurrent() && revision === sessionRevision.current) { setSession(value); setError(""); }
    } catch (failure) { if (isCurrent() && revision === sessionRevision.current) setError(connectionError(failure)); }
    finally { if (isCurrent()) setLoading(false); }
  }, { initial: true, intervalMs: 15000, listen: false });
  useEffect(() => watchPageReturn(() => { void refreshSession(); window.dispatchEvent(new Event(DATA_REFRESH_EVENT)); }), [refreshSession]);
  const logout = () => mutation.run(async () => {
    try { await api("/local/v1/session", { method: "DELETE" }); pausePairingResume(); sessionRevision.current += 1; setSession((previous) => ({ ...previous, connected: false, actor: null })); setNavOpen(false); navigate("/connect"); }
    catch (failure) { setError(errorMessage(failure)); }
  });
  const actor = sessionActor(session);
  const connected = session?.connected === true;
  const online = connected && session.online !== false && session.remote_actions_available !== false;
  const setup = <MemberConnectionSetup session={session} error={error} onRetry={refreshSession} onSession={(value) => { sessionRevision.current += 1; setSession(value); setError(""); if (value?.connected && location.pathname === "/connect") navigate("/app/setup"); }} />;
  const requireConnection = (element) => loading ? <main className="member-loading" role="status">正在读取本机客户端状态…</main> : connected ? element : <Navigate to="/app/setup" replace />;
  return <div className="app-shell member-client"><aside className={`app-nav${navOpen ? " open" : ""}`}>
    <MemberBrand /><nav>
      <NavLink to="/app/setup" onClick={() => setNavOpen(false)}><KeyRound size={18} />连接与 Agent 配置</NavLink>
      {connected && <>
      <NavLink to="/app/submit" onClick={() => setNavOpen(false)}><Upload size={18} />提交任务</NavLink>
      <NavLink to="/app/runs" end onClick={() => setNavOpen(false)}><Boxes size={18} />我的任务</NavLink>
      <NavLink to="/app/contribution" onClick={() => setNavOpen(false)}><Cpu size={18} />贡献计算</NavLink>
      <NavLink to="/app/overview" onClick={() => setNavOpen(false)}><Gauge size={18} />集群总览</NavLink>
      </>}
      <NavLink to="/app/help" onClick={() => setNavOpen(false)}><BookOpen size={18} />帮助与文档</NavLink>
    </nav><div className="nav-account"><div><span>{actor.actor_id || actor.user_id || "尚未连接个人身份"}</span><small>个人身份 · {capabilities?.client_version || "成员客户端"}</small></div>{connected && <button title="退出个人登录" aria-label="退出个人登录" disabled={mutation.busy} onClick={logout}><LogOut size={17} /></button>}</div>
  </aside><section className="app-workspace"><header className="workspace-header">
    <button className="nav-toggle" aria-label="打开导航" aria-expanded={navOpen} onClick={() => setNavOpen(!navOpen)}><Menu size={19} /></button>
    <div className={`member-center${online ? "" : " offline"}`}><CheckCircle2 size={16} /><span>{loading ? "正在读取本机状态" : online ? "中心已连接" : connected ? "中心连接未确认" : "加入课题组以连接中心"}</span><small>{session?.configured_connection ? "管理员预配置的中心连接" : session?.center_url}</small></div>
    <button className="icon-button" aria-label="刷新连接" onClick={() => { void refreshSession(); window.dispatchEvent(new Event(DATA_REFRESH_EVENT)); }}><RefreshCw size={17} /></button>
  </header>{error && <div className="inline-error" role="alert">{error}</div>}
    {connected && !online && <div className="member-offline" role="status"><b>当前离线，保留本机身份与提交记录。</b><p>{session.connection_error?.message || "可以查看本机记录或暂停自己的计算。提交、上传、下载与恢复接活需要重新连接中心。"}</p><Link to="/app/setup">连接自检与恢复</Link> · <Link to="/app/contribution">管理本机计算与暂停</Link></div>}
    <Suspense fallback={<main className="member-loading" role="status">正在加载…</main>}><Routes>
      <Route path="/connect" element={connected ? <Navigate to="/app/setup" replace /> : setup} />
      <Route path="/app/setup" element={setup} />
      <Route path="/app/submit" element={requireConnection(<MemberSubmission actor={actor} online={online} />)} />
      <Route path="/app/runs" element={requireConnection(<MemberOperations online={online} />)} />
      <Route path="/app/runs/:jobId" element={requireConnection(<JobDetail />)} />
      <Route path="/app/contribution" element={requireConnection(<MemberContribution key={`${actor.actor_id}:${session?.center_url}`} session={session} online={online} />)} />
      <Route path="/app/overview" element={requireConnection(<main className="app-page"><ClusterInsights /></main>)} />
      <Route path="/app/help" element={<HelpCenter embedded />} />
      <Route path="/app/help/:slug" element={<HelpCenter embedded />} />
      <Route path="/help/*" element={<Navigate to={`/app${location.pathname}${location.search}${location.hash}`} replace />} />
      <Route path="*" element={loading ? <main className="member-loading" role="status">正在读取本机客户端状态…</main> : <Navigate to={connected ? "/app/submit" : "/app/setup"} replace state={{ from: location.pathname }} />} />
    </Routes></Suspense>
  </section></div>;
}

function PackagePreview({ preview, filename }) {
  return <section className="member-panel member-preview"><header><h2>任务包预览</h2><span>{filename}</span></header><dl className="member-metadata">
    <div><dt>项目</dt><dd>{preview.project_id || "未提供"}</dd></div><div><dt>执行 Profile</dt><dd>{preview.profile_id || "未提供"}</dd></div>
    <div><dt>提交身份</dt><dd>{preview.submitter_id || preview.user_id || "由中心核验"}</dd></div><div><dt>输入文件</dt><dd>{preview.input_count ?? "未知"} 个 · {bytes(preview.total_bytes)}</dd></div>
    <div><dt>计算单元</dt><dd>{preview.unit_count ?? "需要补充分包信息"}</dd></div><div><dt>申报串行耗时</dt><dd>{preview.estimated_duration_seconds == null ? "未知" : `${preview.estimated_duration_seconds} 秒`}</dd></div>
  </dl>{preview.output_contract && <p>输出合同：<code>{typeof preview.output_contract === "string" ? preview.output_contract : preview.output_contract.output_contract_id || "已绑定"}</code></p>}
    {(preview.output_contract_sha256 || preview.package_contents_sha256) && <details className="member-bindings"><summary>任务包绑定信息</summary>{preview.output_contract_sha256 && <p>输出合同 SHA-256：<code>{preview.output_contract_sha256}</code></p>}{preview.package_contents_sha256 && <p>任务包内容 SHA-256：<code>{preview.package_contents_sha256}</code></p>}</details>}
  </section>;
}

function MemberSubmission({ actor, online }) {
  const location = useLocation();
  const [selected, setSelected] = useState(null);
  const [operation, setOperation] = useState(null);
  const [unitCount, setUnitCount] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const mutation = useMutationGuard();
  const operationId = useRef(null);
  const importPackage = (event) => mutation.run(async () => {
    const file = event.target.files?.[0];
    if (!file) return;
    setBusy("import"); setError(""); setSelected(null); setOperation(null); operationId.current = null;
    try {
      const imported = await api("/local/v1/packages", { method: "POST", headers: { "Content-Type": "application/zip", "X-RCN-Filename": encodeURIComponent(file.name) }, body: file });
      setSelected(imported); setUnitCount(""); setOperation(imported.operation || null);
      operationId.current = imported.operation_id || crypto.randomUUID();
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(""); event.target.value = ""; }
  }, event);
  const plan = (event) => mutation.run(async () => {
    event.preventDefault();
    if (!online) return;
    setBusy("plan"); setError("");
    try {
      const body = { package_id: selected.package_id };
      if (requiresUnitCount(previewOf(selected))) body.requested_unit_count = validateUnitCount(unitCount);
      setOperation(await api(`/local/v1/operations/${operationId.current}`, { method: "PUT", body: JSON.stringify(body) }));
    } catch (failure) {
      if (!failure.status || failure.status >= 500) {
        try { setOperation(await api(`/local/v1/operations/${operationId.current}`)); }
        catch { setError(`${errorMessage(failure)}。原提交编号已保留，再次生成预览会恢复同一记录。`); }
      } else setError(errorMessage(failure));
    }
    finally { setBusy(""); }
  }, event);
  return <main className="app-page member-page"><div className="page-title"><div><span>MEMBER / SUBMIT</span><h1>提交科研任务</h1><p>导入 Workbench 准备的任务包，按原提交记录上传、计算和回收。</p></div></div>
    <MyPersonalAccess enabled={online} />
    <ol className="member-steps" aria-label="提交流程"><li className={!selected ? "current" : "done"}>选择任务包</li><li className={selected && !operation ? "current" : operation ? "done" : ""}>校验与预览</li><li className={operation ? "current" : ""}>确认、上传与计算</li><li>下载核验结果</li></ol>
    <section className="member-panel member-import"><div><FolderOpen size={24} /><h2>选择任务 ZIP</h2><p>任务包应绑定你的个人身份、获授权项目、执行 Profile 和输出合同。</p><p>还没有任务包？让本机 Agent 按指南准备，再在这里预览与提交。</p><Link className="button small" to="/app/help/member-task-package" onClick={() => rememberHelpReturn(location)}><BookOpen size={16} />如何准备任务包</Link></div><label className={`button button-primary member-file-button${busy ? " disabled" : ""}`}><Upload size={16} />{busy === "import" ? "正在导入与核验" : "选择任务包"}<input aria-label="选择任务包" type="file" accept=".zip,application/zip" onChange={importPackage} disabled={Boolean(busy)} /></label></section>
    {error && <div className="inline-error" role="alert">{error}</div>}
    {selected && <PackagePreview preview={previewOf(selected)} filename={selected.filename} />}
    {selected && !operation && <form className="member-panel member-plan" onSubmit={plan}>
      {requiresUnitCount(previewOf(selected)) && <><h2>补充分包信息</h2><p>任务包没有可用的耗时与分包信息，请明确本次要生成的计算单元数。</p><label>请求计算单元数<input type="number" min="1" step="1" required value={unitCount} onChange={(event) => setUnitCount(event.target.value)} /></label></>}
      <p>中心将核验 {actor.actor_id || actor.user_id || "当前身份"} 的项目提交权及执行环境。</p><button className="button button-primary" disabled={Boolean(busy) || !online}><ArrowRight size={16} />{busy === "plan" ? "正在生成提交预览" : "生成提交预览"}</button>
    </form>}
    {operation && <OperationCard operation={operation} onChange={setOperation} online={online} />}
  </main>;
}

function useOperationRefresh(operation, onChange, online) {
  const id = operation.operation_id;
  const refreshNeeded = !operationActions(operation).verified && (Boolean(operation.job_id)
    || ["planning-unknown", "confirm-unknown"].includes(operation.phase));
  usePageRefresh(async ({ signal, isCurrent }) => {
    try { const updated = await api(`/local/v1/operations/${encodeURIComponent(id)}`, { signal }); if (isCurrent()) onChange(updated); }
    catch { /* An explicit action reports errors; polls retain the saved operation. */ }
  }, { key: id, intervalMs: 5000, enabled: Boolean(id && refreshNeeded && online) });

}

function OperationCard({ operation, onChange, online }) {
  const [busy, setBusy] = useState("");
  const mutation = useMutationGuard();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [rerunOpen, setRerunOpen] = useState(false);
  const actions = operationActions(operation);
  useOperationRefresh(operation, onChange, online);
  const runAction = (action) => mutation.run(async () => {
    if (!online && action !== "collection/pause") return;
    setBusy(action); setError(""); setNotice("");
    try {
      const updated = action === "refresh" ? await api(`/local/v1/operations/${operation.operation_id}`)
        : await mutateAndRecover(api, operation.operation_id, action);
      onChange(updated); setNotice(updated.recovery_notice || (action === "confirm" && actions.hasJob ? "已核对原 Job，未新建任务。" : ""));
    } catch (failure) { setError(errorMessage(failure)); }
    finally { setBusy(""); }
  });
  const rerun = () => mutation.run(async () => {
    if (!online) return;
    setBusy("rerun"); setError("");
    const newId = crypto.randomUUID();
    try { onChange(await api(`/local/v1/operations/${operation.operation_id}/rerun`, { method: "POST", body: JSON.stringify({ operation_id: newId }) })); setRerunOpen(false); setNotice("已生成新的提交预览，请核对后确认。"); }
    catch (failure) {
      if (!failure.status || failure.status >= 500) {
        try { onChange(await api(`/local/v1/operations/${newId}`)); setRerunOpen(false); setNotice("已恢复新的提交预览，请核对后确认。"); }
        catch { setError(`${errorMessage(failure)}。请先到“我的任务”恢复查询，新的提交尚未确认。`); }
      } else setError(errorMessage(failure));
    }
    finally { setBusy(""); }
  });
  const jobId = operation.job_id || operation.job?.job_id;
  return <article className="member-panel member-operation" data-operation-id={operation.operation_id}>
    <header><div><h2>{previewOf(operation).project_id || "科研任务"}</h2><small>提交记录 <code>{operation.operation_id}</code></small></div><span className="member-badge">{operationLabel(operation)}</span></header>
    {operation.preview && <dl className="member-metadata"><div><dt>执行 Profile</dt><dd>{operation.preview.profile_id || "待核验"}</dd></div><div><dt>计算单元</dt><dd>{operation.preview.unit_count ?? operation.requested_unit_count ?? "待核验"}</dd></div></dl>}
    {jobId && <p>Job：<Link className="member-job-link" to={`/app/runs/${encodeURIComponent(jobId)}`}>{jobId}</Link></p>}
    {operation.job && <p className="member-progress-text">计算进度：{operation.job.completed_units ?? "未知"} / {operation.job.total_units ?? "未知"} 单元</p>}
    {operation.upload && <TransferProgress title="输入上传" progress={operation.upload} />}
    {operation.collection && <TransferProgress title="结果下载与核验" progress={collectionProgress(operation)} />}
    {(operation.collection?.stage || operation.collection?.state) === "restore_pending" && <p className="member-notice" role="status">该下载使用已登记归档来源，当前进度见上方状态。取回后直接保存到本机结果目录；暂停或等待时保留原下载记录和已核验文件。</p>}
    {operation.collection_control?.state === "retry_wait" && <p className="member-notice" role="status">连接或存储暂时不可用，后台将自动续传原任务，已核验文件会保留。</p>}
    {operation.collection_control?.state === "user_paused" && <p className="member-notice" role="status">下载已暂停，断点保留。点击“下载并核验结果”继续原任务。</p>}
    {actions.canPauseCollection && <button className="button" disabled={Boolean(busy)} onClick={() => runAction("collection/pause")}><Pause size={16} />暂停结果下载</button>}
    {actions.verified && operation.collection?.directory && <div className="member-result" role="status"><CheckCircle2 size={18} /><div><b>结果已下载并通过校验</b><p>本机目录：<code>{operation.collection.directory}</code></p><small>科研数据集的正式导入由项目侧 Workbench 完成。</small></div></div>}
    {(error || operation.error?.message) && <div className="inline-error" role="alert">{error || operation.error.message}</div>}
    {notice && <p className="member-notice" role="status">{notice}</p>}
    <fieldset className="member-actions member-action-group" disabled={!online} aria-label="任务操作">
      {actions.canConfirm && <button className="button button-primary" disabled={Boolean(busy)} onClick={() => runAction("confirm")}><CheckCircle2 size={16} />{busy === "confirm" ? "正在确认" : "确认提交"}</button>}
      {actions.canUpload && <button className="button button-primary" disabled={Boolean(busy)} onClick={() => runAction("upload")}><Upload size={16} />{busy === "upload" ? "正在恢复上传" : "上传 / 继续上传"}</button>}
      {actions.canCollect && <button className="button button-primary" disabled={Boolean(busy)} onClick={() => runAction("collect")}><Download size={16} />{busy === "collect" ? "正在启动下载" : "下载并核验结果"}</button>}
      <button className="button" disabled={Boolean(busy)} onClick={() => runAction("refresh")}><RefreshCw size={15} />恢复查询</button>
      {actions.hasJob && <button className="button" disabled={Boolean(busy)} onClick={() => runAction("confirm")}>核对原提交</button>}
      {actions.hasJob && <button className="button" disabled={Boolean(busy)} onClick={() => setRerunOpen(true)}>重新计算…</button>}
    </fieldset>
    {rerunOpen && <div className="member-rerun" role="group" aria-label="确认重新计算"><b>重新计算将生成新的提交编号。</b><p>原任务及结果保留。仅恢复断线或查询进度时，请使用“恢复查询”。</p><div className="member-actions"><button className="button button-primary" disabled={Boolean(busy) || !online} onClick={rerun}>生成新提交预览</button><button className="button" onClick={() => setRerunOpen(false)}><X size={15} />返回原任务</button></div></div>}
  </article>;
}

function TransferProgress({ title, progress }) {
  const completed = progress.verified_files ?? progress.completed_units ?? progress.completed_files;
  const total = progress.total_units ?? progress.total_files;
  const noun = progress.total_units != null || progress.unit === "unit" ? "单元" : "文件";
  const fraction = completed != null && total > 0 ? Math.max(0, Math.min(1, completed / total)) : null;
  const transferState = progress.stage || progress.state;
  const states = { complete: "完成", completed: "完成", verified: "校验通过", uploading: "正在上传", collecting: "正在下载", planned: "等待开始", prepare: "正在准备", uploaded: "已上传", preparing: "正在校验源文件", restore_pending: "等待归档取回", downloading: "正在续传文件", bytes_complete: "文件已收齐，正在收尾", verifying: "正在核验结果", finalizing: "正在保存回收回执", finalized: "回收完成", retry_wait: "等待自动恢复", paused: "已暂停", waiting: "等待下载槽位", conflict: "需要核对结果", credentials_required: "请恢复登录" };
  return <div className="member-transfer"><div><b>{title}</b><span>{progress.message || states[transferState] || "正在处理"}{completed != null && total != null ? ` · ${completed} / ${total} ${noun}` : ""}</span></div>{fraction != null && <progress aria-label={title} value={fraction} max="1" />}{transferState === "preparing" && progress.source_total_bytes > 0 && <small>源文件校验：{(Number(progress.source_checked_bytes || 0) / 1048576).toFixed(1)} / {(progress.source_total_bytes / 1048576).toFixed(1)} MiB</small>}</div>;
}

function MemberOperations({ online }) {
  const [operations, setOperations] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const refresh = usePageRefresh(async ({ signal, isCurrent }) => {
    try {
      const data = await api("/local/v1/operations", { signal });
      if (isCurrent()) { setOperations(data.operations || []); setError(""); }
    } catch (failure) { if (isCurrent()) setError(errorMessage(failure)); }
    finally { if (isCurrent()) setLoading(false); }
  }, { initial: true });
  const update = useCallback((operation) => setOperations((current) => {
    if (current.some((item) => item.operation_id === operation.operation_id)) return current.map((item) => item.operation_id === operation.operation_id ? operation : item);
    return [operation, ...current];
  }), []);
  return <main className="app-page member-page"><div className="page-title"><div><span>MEMBER / RUNS</span><h1>我的任务</h1><p>本机保存的提交记录可在重启客户端后继续上传、查询和回收。</p></div><div className="page-actions"><button className="button" onClick={refresh}><RefreshCw size={15} />刷新任务</button></div></div>
    {error && <div className="inline-error" role="alert">{error}</div>}
    {loading ? <p role="status">正在读取提交记录…</p> : !operations.length ? <section className="member-panel"><h2>还没有提交记录</h2><p>准备好项目任务包后即可提交。</p><Link className="button button-primary" to="/app/submit"><Upload size={16} />提交任务</Link></section> : operations.map((operation) => <OperationCard key={operation.operation_id} operation={operation} onChange={update} online={online} />)}
  </main>;
}

export function MemberContribution({ online, session }) {
  const [state, setState] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const mutation = useMutationGuard();
  const [pending, setPending] = useState([]);
  const pendingRef = useRef([]);
  const scopeRef = useRef(null);
  const loadedScope = useRef("");
  const [blocked, setBlocked] = useState(false);
  const [notDelivered, setNotDelivered] = useState({});
  const [notice, setNotice] = useState("");
  const [invite, setInvite] = useState("");
  const [workRoot, setWorkRoot] = useState("");
  const [cpus, setCpus] = useState(1);
  const [memory, setMemory] = useState(4096);
  const [memoryReserve, setMemoryReserve] = useState(4096);
  const [schedule, setSchedule] = useState({ days: [0, 1, 2, 3, 4, 5, 6], start: "00:00", end: "00:00" });
  const [scheduleEdited, setScheduleEdited] = useState(false);
  const [timezone, setTimezone] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone);
  const [consent, setConsent] = useState(false);
  const preferencesHydrated = useRef(false);
  const checkpoints = (values) => {
    const saved = saveContributionCheckpoints(localStorage, scopeRef.current, values);
    pendingRef.current = saved; setPending(saved);
  };
  const acceptReceipt = (receipt, checkpoint) => {
    if (receipt.result) setState((previous) => !previous || receipt.result.revision >= previous.revision ? receipt.result : previous);
    if (!["completed", "failed"].includes(receipt.operation.status)) {
      setNotice("原请求结果尚未确认，编号已保留；不会重复配置机器或重发偏好。");
      return;
    }
    checkpoints(pendingRef.current.filter((item) => item.operation_id !== checkpoint.operation_id));
    if (receipt.operation.status === "failed") {
      setError(receipt.operation.error.message); setNotice("原请求已确认失败，未应用到中心；新修改需要你明确操作。"); return;
    }
    setNotice("原接入请求已核对，原结果已确认。");
  };
  const refresh = usePageRefresh(async ({ signal, isCurrent }) => {
    try {
      const value = await api("/local/v1/contribution", { signal });
      if (!isCurrent()) return;
      setState(value); setError("");
      if (!preferencesHydrated.current && (value.preferences || value.suggested)) {
        preferencesHydrated.current = true;
        if (value.suggested) {
          setCpus(value.suggested.max_cpus); setMemory(value.suggested.max_memory_mb);
          setMemoryReserve(value.suggested.memory_reserve_mb);
        }
        if (value.preferences?.max_cpus != null) setCpus(value.preferences.max_cpus);
        if (value.preferences?.max_memory_mb != null) setMemory(value.preferences.max_memory_mb);
        if (value.preferences?.memory_reserve_mb != null) setMemoryReserve(value.preferences.memory_reserve_mb);
        if (value.preferences?.timezone) setTimezone(value.preferences.timezone);
        const windows = value.preferences?.weekly_windows;
        if (windows && Object.keys(windows).length) {
          const first = Object.values(windows).find((items) => items.length)?.[0];
          if (first) setSchedule({ days: Object.keys(windows).filter((day) => windows[day].length).map(Number), start: first.start, end: first.end });
        }
        setScheduleEdited(false);
      }
      if (value.work_root) setWorkRoot(value.work_root);
      const scope = contributionScope(session, value);
      const scopeKey = JSON.stringify(scope);
      if (loadedScope.current !== scopeKey) {
        loadedScope.current = scopeKey;
        scopeRef.current = scope;
        let saved;
        try { saved = loadContributionCheckpoints(localStorage, scope); }
        catch (failure) { setBlocked(true); throw failure; }
        for (const operation of value.pending_operations || []) {
          if (!saved.some((item) => item.operation_id === operation.operation_id)) saved.push({ ...scope,
            operation_id: operation.operation_id, kind: operation.kind, action: operation.kind,
            machine_id: operation.machine_id, expected_revision: operation.expected_revision });
        }
        try { checkpoints(saved); }
        catch (failure) { setBlocked(true); throw failure; }
        if (saved.length) await mutation.run(async () => {
          setBusy("recovery");
          try {
            for (const checkpoint of saved) {
              try {
                const receipt = await readContributionOriginal((path) => api(path, { signal }), checkpoint);
                if (isCurrent()) acceptReceipt(receipt, checkpoint);
              } catch (failure) {
                if (isCurrent()) {
                  setNotDelivered((current) => ({ ...current, [checkpoint.operation_id]: contributionNotFound(failure) }));
                  setError(errorMessage(failure));
                }
              }
            }
          } finally { if (isCurrent()) setBusy(""); }
        });
      }
    } catch (failure) { if (isCurrent()) setError(errorMessage(failure)); }
  }, { initial: true });
  const resourcePreferences = () => {
    if (scheduleEdited || !state?.preferences?.weekly_windows) {
      if (!schedule.days.length) throw new Error("请至少选择一个允许计算的星期");
    }
    return { max_cpus: Number(cpus), max_memory_mb: Number(memory), memory_reserve_mb: Number(memoryReserve), min_free_disk_mb: 10240, reserved_cpu_percent: 25, timezone, weekly_windows: !scheduleEdited && state?.preferences?.weekly_windows ? state.preferences.weekly_windows : Object.fromEntries(schedule.days.map((day) => [day, [{ start: schedule.start, end: schedule.end }]])) };
  };
  const editSchedule = (change) => { setScheduleEdited(true); setSchedule(change); };
  const perform = async (kind, payload, action) => {
    if (blocked || pendingRef.current.length && (action !== "pause" || pendingRef.current.some((item) => item.action === "pause"))) {
      setError("请先核对原接入请求；未知结果不能转为新的配置或偏好修改。"); return;
    }
    setBusy(kind); setError(""); setNotice("");
    try {
      const scope = contributionScope(session, state);
      scopeRef.current = scope;
      let machine = state.machine_id || "";
      if (kind === "setup") { try { machine = JSON.parse(payload.invite).machine_id || ""; } catch { /* server validates the private invite */ } }
      const checkpoint = { ...scope, kind, action, machine_id: machine, expected_revision: state.revision, operation_id: crypto.randomUUID() };
      checkpoints([...pendingRef.current, checkpoint]);
      try { acceptReceipt(await submitContribution(api, checkpoint, payload), checkpoint); }
      catch (failure) {
        setNotDelivered((current) => ({ ...current, [checkpoint.operation_id]: failure.notDelivered === true }));
        throw failure;
      }
    } catch (failure) { setError(errorMessage(failure)); }
    finally {
      if (kind === "setup") { setInvite(""); setConsent(false); }
      setBusy("");
    }
  };
  const recover = (checkpoint) => mutation.run(async () => {
    setBusy("recovery"); setError("");
    try { acceptReceipt(await readContributionOriginal(api, checkpoint), checkpoint); }
    catch (failure) {
      setNotDelivered((current) => ({ ...current, [checkpoint.operation_id]: contributionNotFound(failure) }));
      setError(errorMessage(failure));
    } finally { setBusy(""); }
  });
  const setup = (event) => mutation.run(async () => {
    event.preventDefault();
    if (!online) return;
    await perform("setup", { invite: invite.trim(), work_root: workRoot.trim(), accepted: consent, ...resourcePreferences() }, "setup");
  }, event);
  const preferences = (changes) => mutation.run(async () => {
    if (!online && changes.paused !== true) return;
    await perform("preferences", changes, changes.paused === true ? "pause" : changes.paused === false ? "resume" : "preferences");
  });
  const [ownerConsent, setOwnerConsent] = useState(false);
  const registered = state?.self_registration && state.phase === "registered";
  const registering = state?.self_registration && state.phase === "registering";
  const addComputer = () => mutation.run(async () => {
    if (!online || !state?.contribution_id || !ownerConsent || blocked || pendingRef.current.length) return;
    setBusy("register"); setError(""); setNotice("");
    try {
      const response = await api("/local/v1/contribution/computer", {
        method: "PUT", body: JSON.stringify({ accepted: true, contribution_id: state.contribution_id,
          ...(state.legacy_available ? { recover_original: true } : {}) }),
      });
      if (!response?.machine_id || response.contribution_id !== state.contribution_id ||
          response.phase !== "registered" || !response.self_registration || response.admission?.grants_execution !== false) {
        throw new Error("未确认本机登记结果，请保留原记录。");
      }
      if (response.suggested) {
        setCpus(response.suggested.max_cpus); setMemory(response.suggested.max_memory_mb);
        setMemoryReserve(response.suggested.memory_reserve_mb); preferencesHydrated.current = true;
      }
      setState(response); setOwnerConsent(false);
    } catch (failure) {
      setError(errorMessage(failure) + " 请在本机用原账号继续，重复点击将核对同一台电脑。");
    } finally { setBusy(""); }
  });
  const [linkConsent, setLinkConsent] = useState(false);
  const restoreLink = () => mutation.run(async () => {
    if (!online || !linkConsent || !registered || !state?.can_restore_link || blocked || pendingRef.current.length) return;
    setBusy("link"); setError(""); setNotice("");
    try {
      const result = await api("/local/v1/contribution/restore-link", {
        method: "POST", body: JSON.stringify({ accepted: true, contribution_id: state.contribution_id,
          machine_id: state.machine_id }),
      });
      if (result?.machine_id !== state.machine_id || result.contribution_id !== state.contribution_id ||
          !result.legacy_registration || result.admission?.grants_execution !== false) {
        throw new Error("原连接尚未确认，请刷新状态。");
      }
      setState(result);
      setNotice(result.link_requested ? "已请求原连接服务运行。稍后刷新，查看中心是否收到连接。" : "中心已看到原连接端口。");
    } catch (failure) {
      setError(errorMessage(failure));
    } finally { setLinkConsent(false); setBusy(""); }
  });
  useEffect(() => {
    if (!state?.channel || busy) return undefined;
    const id = setInterval(() => { if (!document.hidden) void refresh(); }, 12000);
    return () => clearInterval(id);
  }, [Boolean(state?.channel), busy, refresh]);
  const share = (action) => mutation.run(async () => {
    if (busy || blocked || pendingRef.current.length || (action !== "pause" && !online)) return;
    setBusy(action); setError(""); setNotice("");
    try {
      const payload = { action, accepted: true, contribution_id: state.contribution_id,
        machine_id: state.machine_id, revision: state.revision };
      if (action === "install") {
        if (!consent) return;
        payload.resume_original = Boolean(state.legacy_registration);
        payload.preferences = { ...resourcePreferences(), keyboard_idle_min_s: 0 };
      }
      const result = await api("/local/v1/contribution/share", { method: "POST", body: JSON.stringify(payload) });
      if (!result?.channel || result.machine_id !== state.machine_id) throw new Error("本机配置待核对");
      setState(result); setConsent(false);
    } catch (failure) { setError(errorMessage(failure)); } finally { setBusy(""); }
  });
  const connected = Boolean(!state?.self_registration && (state?.machine_id || state?.configured));
  const paused = state?.preferences?.paused ?? state?.paused;
  const pendingPause = pending.some((item) => item.action === "pause");
  const saveResources = (event) => {
    event.preventDefault();
    if (!online) return;
    try { void preferences(resourcePreferences()); } catch (failure) { setError(failure.message); }
  };
  return <main className="app-page member-page"><div className="page-title"><div><span>MEMBER / COMPUTE</span><h1>贡献我的电脑</h1><p>按你的允许时间和资源预算接活。个人任务提交可以独立使用。</p></div></div>
    {error && <div className="inline-error" role="alert">{error}</div>}
    {notice && <p role="status">{notice}</p>}
    {pending.map((checkpoint) => <section className="member-panel" key={checkpoint.operation_id} data-contribution-operation={checkpoint.operation_id}><h2>原接入请求待核对</h2><p>原编号 <code>{checkpoint.operation_id}</code> 已保留。重载后只查询此请求，不会重新配置机器。</p><button className="button" disabled={Boolean(busy)} onClick={() => recover(checkpoint)}>核对原接入请求</button>{notDelivered[checkpoint.operation_id] && <button className="button" disabled={Boolean(busy)} onClick={() => checkpoints(pendingRef.current.filter((item) => item.operation_id !== checkpoint.operation_id))}>结束已核实未送达的请求</button>}</section>)}
    {state?.policy_sync_pending && <p className="member-notice" role="status">本机暂停已生效，中心策略尚未同步。恢复连接并确认中心支持原回执后，再明确保存偏好或恢复接活。</p>}
    {registered ? <section className="member-panel" aria-label="电脑登记结果">
      <h2>{state.legacy_registration ? "已找回这台电脑" : "已添加这台电脑"}</h2>
      <p><code>{state.machine_id}</code></p>
      {state.channel ? <div className="member-contribution-form">
        <h3>{state.paused ? "已暂停接新任务" : ({
          ready: "已连接，正在等合适的任务", running: "正在计算", starting: "正在启动本机计算程序",
          waiting: "等待中心确认接单条件", login: "请重新登录原账号", disk: "工作盘空间不足",
          unconfirmed: "暂未收到确认，正在用原记录重连", connecting: "正在连接计算中心"
        })[state.channel.phase] || "正在核对本机状态"}</h3>
        <p>最多 1 个任务，{state.preferences?.max_cpus} 线程，内存上限 {state.preferences?.max_memory_mb} MiB。请保持客户端运行。暂停后在算任务会继续并正常回传。</p>
        {state.channel.checked_at && <p>最近检查　{new Date(state.channel.checked_at).toLocaleString()}</p>}
        <button className="button button-primary" disabled={Boolean(busy) || (state.paused && !online)}
          onClick={() => share(state.paused ? "resume" : "pause")}>{state.paused ? "恢复接单" : "暂停接单"}</button>
      </div> : <>
      <form className="member-contribution-form" onSubmit={(e) => { e.preventDefault(); void share("install"); }}>
        <h3>{state.legacy_registration ? "沿用原编号，重新贡献计算" : "让这台电脑接单"}</h3>
        <p>需要本机已有 COMSOL 6.4 和有效许可。安装程序会在 Windows 确认后创建专用普通账户和计算任务，自动连接中心。无需另收邀请或开放网络端口。</p>
        <ResourceInputs cpus={cpus} setCpus={setCpus} memory={memory} setMemory={setMemory} memoryReserve={memoryReserve} setMemoryReserve={setMemoryReserve} />
        <ScheduleInputs schedule={schedule} setSchedule={editSchedule} timezone={timezone} setTimezone={setTimezone} />
        <p>至少保留 25% 线程、4096 MiB 内存和 10 GiB 磁盘。每次只接一个任务，保持登录并打开客户端即可。可随时暂停。</p>
        <label className="member-consent"><input type="checkbox" required checked={consent} onChange={(e) => setConsent(e.target.checked)} />
          <span>我同意按以上预算和时段{state.legacy_registration ? "恢复这台电脑的贡献，解除此前因我用机而设的暂停" : "贡献本机算力"}，接收组内成员已批准的 COMSOL 任务。</span></label>
        <button className="button button-primary" disabled={Boolean(busy) || blocked || !online || !consent || pending.length > 0}>
          {busy === "install" ? "正在配置，请查看 Windows 提示…" : "启用自动接单"}</button>
      </form>
      <details><summary>登记详情和旧连接</summary>
      <p role="status">{state.registration_status === "unconfirmed" ? "已保留登记回执，当前未能核对中心状态。"
        : state.registration_status === "enabled" ? "中心已启用这台电脑，请到集群总览查看在线状态和实际任务。"
        : state.registration_status === "paused" ? "中心已保留本机配置，当前未启用新任务。"
        : "已登记，尚未接单。计算环境、许可和连接验收完成后，还需要你确认资源预算与可用时间。"}</p>
      {state.legacy_registration && <>
        <p>{state.listener === "observed" ? "中心已看到原连接端口。实际在线和接单情况以集群总览为准。"
          : state.listener === "absent" ? "中心暂未看到这台电脑的原连接。"
          : "当前未能核对原连接。请保持网络畅通，稍后刷新。"}</p>
        {state.last_heartbeat_at && <p>最近一次机器心跳　{new Date(state.last_heartbeat_at).toLocaleString()}</p>}
        {(state.owner_paused || state.center_paused) && <p>{state.owner_paused && state.center_paused
          ? "机主和中心均已暂停接活。" : state.owner_paused ? "机主已暂停接活。" : "中心已暂停接活。"} 恢复连接会保留这些设置。</p>}
        {state.can_restore_link && <div className="member-contribution-form">
          <label className="member-consent"><input type="checkbox" checked={linkConsent} onChange={(event) => setLinkConsent(event.target.checked)} />
            <span>我同意启动这台电脑已有的连接任务。Windows 可能要求管理员确认。不会新建服务或更改接活设置。</span></label>
          <button className="button button-primary" disabled={Boolean(busy) || blocked || pending.length > 0 || !online || !linkConsent}
            onClick={restoreLink}>{busy === "link" ? "正在核对原连接" : "恢复原连接"}</button>
        </div>}
      </>}
      </details></>}
      <button className="button" disabled={Boolean(busy)} onClick={refresh}>刷新状态</button>
    </section> : connected ? <section className="member-panel"><header><h2>{state.machine_id || "我的计算节点"}</h2><span className="member-badge">{paused ? "已暂停接活" : state.message || state.status || "已接入"}</span></header><p>COMSOL：{state.comsol_version || state.runtime?.comsol_version || "等待检测"} · 验收：{state.admission?.message || state.admission?.status || "等待异步验收"}</p><p>注销后停止启动新单元，正在计算的单元继续排空；锁屏继续计算。</p><form className="member-resource-form" onSubmit={saveResources}><ResourceInputs cpus={cpus} setCpus={setCpus} memory={memory} setMemory={setMemory} memoryReserve={memoryReserve} setMemoryReserve={setMemoryReserve} /><ScheduleInputs schedule={schedule} setSchedule={editSchedule} timezone={timezone} setTimezone={setTimezone} /><button className="button" disabled={Boolean(busy) || blocked || pending.length > 0 || !online}>保存资源预算与时间</button></form><div className="member-actions"><button className="button button-primary" disabled={Boolean(busy) || blocked || pendingPause || pending.length > 0 && paused || (!online && paused)} onClick={() => preferences({ paused: !paused })}>{paused ? <Play size={16} /> : <Pause size={16} />}{paused ? "恢复接活" : "暂停接活"}</button><button className="button" disabled={Boolean(busy)} onClick={refresh}><RefreshCw size={16} />刷新接入状态</button></div></section>
      : <>
        {(registering || !state?.phase || state.phase === "not-configured") && <section className="member-panel member-contribution-form">
          <h2>{state?.legacy_available ? "找回这台电脑" : "添加这台电脑"}</h2>
          <p>{state?.legacy_available ? "发现原机登记。用原机主账号核对工作盘，即可沿用原机器和暂停设置。无需删除文件或索取邀请。"
            : "使用已登录的课题组账号登记本机，无需邀请码。登记不会安装服务、启动计算或解除暂停。"}</p>
          <label className="member-consent"><input type="checkbox" checked={ownerConsent} onChange={(event) => setOwnerConsent(event.target.checked)} />
            <span>{state?.legacy_available ? "我同意用机器编号和工作盘标记摘要向本组中心核对原登记。"
              : "我有权添加这台电脑，同意向本组中心登记设备名、CPU 线程数、内存和客户端版本。"}</span></label>
          <button className="button button-primary" type="button" onClick={addComputer}
            disabled={Boolean(busy) || blocked || pending.length > 0 || !state?.contribution_id || !ownerConsent || !online}>
            {busy === "register" ? "正在核对本机" : state?.legacy_available ? "找回这台电脑" : registering ? "继续原机登记" : "添加这台电脑"}</button>
        </section>}
        {!registering && <details className="member-panel" open={Boolean(state?.phase && state.phase !== "not-configured")}>
        <summary>已有私密邀请或原接入记录</summary>
        <form className="member-contribution-form" onSubmit={setup}><h2>使用私密机器邀请接入</h2><p>电脑需要已有 COMSOL 6.4。客户端会检测安装与许可，并在安装必要组件时请求 Windows 管理员确认。</p><label>私密 v2 机器邀请<textarea value={invite} onChange={(event) => setInvite(event.target.value)} required autoComplete="off" /></label><label>计算工作目录<input value={workRoot} readOnly /></label><p>首版使用专用账户的受管计算目录。</p><ResourceInputs cpus={cpus} setCpus={setCpus} memory={memory} setMemory={setMemory} memoryReserve={memoryReserve} setMemoryReserve={setMemoryReserve} /><ScheduleInputs schedule={schedule} setSchedule={editSchedule} timezone={timezone} setTimezone={setTimezone} /><p>至少保留 25% 调度线程预算和 10 GiB 磁盘空间供你使用。</p><label className="member-consent"><input type="checkbox" checked={consent} onChange={(event) => setConsent(event.target.checked)} required /><span>我同意在所设资源范围内贡献计算，并保留随时暂停的权利。</span></label><button className="button button-primary" disabled={Boolean(busy) || blocked || pending.length > 0 || !consent || !workRoot || !online}><Cpu size={16} />{busy === "setup" ? "正在配置接入" : "同意并接入计算"}</button></form></details>}</>}
  </main>;
}

function ResourceInputs({ cpus, setCpus, memory, setMemory, memoryReserve, setMemoryReserve }) {
  return <div className="member-resource-fields"><label>最多调度 CPU 线程<input type="number" min="1" max="256" step="1" value={cpus} onChange={(event) => setCpus(event.target.value)} required /></label><label>内存预算（MiB）<input type="number" min="256" max="1048576" step="256" value={memory} onChange={(event) => setMemory(event.target.value)} required /></label><label>为本机保留内存（MiB）<input type="number" min="0" max="1048576" step="256" value={memoryReserve} onChange={(event) => setMemoryReserve(event.target.value)} required /></label></div>;
}

function ScheduleInputs({ schedule, setSchedule, timezone, setTimezone }) {
  const dayNames = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
  return <fieldset className="member-schedule"><legend>允许计算时间</legend><div className="member-weekdays">{dayNames.map((name, day) => <label key={day}><input type="checkbox" checked={schedule.days.includes(day)} onChange={(event) => setSchedule((current) => ({ ...current, days: event.target.checked ? [...current.days, day].sort() : current.days.filter((value) => value !== day) }))} />{name}</label>)}</div><div className="member-resource-fields"><label>每天开始时间<input type="time" value={schedule.start} onChange={(event) => setSchedule((current) => ({ ...current, start: event.target.value }))} required /></label><label>每天结束时间<input type="time" value={schedule.end} onChange={(event) => setSchedule((current) => ({ ...current, end: event.target.value }))} required /></label><label>时区<input value={timezone} onChange={(event) => setTimezone(event.target.value)} required /></label></div><p>开始和结束相同时表示全天；结束早于开始时表示跨午夜。</p></fieldset>;
}
