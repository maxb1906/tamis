<script>
  import { onMount } from 'svelte'
  import { api, on } from './lib/api.js'
  import { t, catalog, lang, fmtRate } from './lib/i18n.js'
  import StartScreen from './lib/StartScreen.svelte'
  import AlertsTab from './lib/AlertsTab.svelte'
  import FlowsTab from './lib/FlowsTab.svelte'
  import DnsTab from './lib/DnsTab.svelte'
  import NoiseTab from './lib/NoiseTab.svelte'

  let screen = $state('start') // start | session
  let tab = $state('alerts')
  let info = $state({ version: '', languages: ['fr', 'nl', 'en'] })
  let alerts = $state(new Map())
  let dns = $state(new Map())
  let flows = $state(new Map())
  let noise = $state([])
  let stats = $state(null)
  let running = $state(false)
  let paused = $state(false)
  let message = $state('')

  const alertList = $derived([...alerts.values()])
  const dnsList = $derived([...dns.values()])
  const flowList = $derived([...flows.values()])
  const critical = $derived(alertList.filter((a) => a.severity === 'critical' || a.severity === 'high').length)

  function reset() {
    alerts = new Map(); dns = new Map(); flows = new Map(); noise = []; stats = null
  }

  function apply(b) {
    if (b.alerts?.length) { const m = new Map(alerts); for (const a of b.alerts) m.set(a.id, a); alerts = m }
    if (b.dns?.length) { const m = new Map(dns); for (const d of b.dns) m.set(d.name.toLowerCase() + '|' + d.type + '|' + d.transport, d); dns = m }
    if (b.flows?.length) { const m = new Map(flows); for (const f of b.flows) m.set(f.id, f); flows = m }
    if (b.noise) noise = b.noise
    if (b.stats) stats = b.stats
  }

  async function setLang(l) {
    catalog.set(await api.SetLang(l))
    lang.set(l)
    document.documentElement.lang = l
    if (screen === 'session') {
      const s = await api.Snapshot()
      alerts = new Map((s.alerts || []).map((a) => [a.id, a]))
    }
  }

  onMount(async () => {
    try {
      info = await api.Info()
      lang.set(info.lang)
      catalog.set(await api.Catalog(info.lang))
      document.documentElement.lang = info.lang
    } catch (e) { message = String(e) }
    on('batch', apply)
    on('stopped', (i) => { running = false; if (i?.error) message = i.error })
  })

  function started() { reset(); screen = 'session'; running = true; paused = false; message = '' }
  async function stop() { await api.Stop(); running = false }
  async function togglePause() { paused = !paused; await api.Pause(paused) }
  async function newCapture() { if (running) await api.Stop(); running = false; screen = 'start' }
  async function save(kind) {
    try {
      const p = kind === 'report' ? await api.SaveReport(false) : await api.SaveEvidence()
      if (p) message = $t('gui.saved', { path: p })
    } catch (e) { message = String(e) }
  }

  const tabs = ['alerts', 'flows', 'dns', 'noise']
  const duration = $derived.by(() => {
    if (!stats?.start || stats.start.startsWith('0001')) return ''
    const s = Math.max(0, Math.round((new Date(stats.now) - new Date(stats.start)) / 1000))
    return `${Math.floor(s / 3600)}:${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
  })
</script>

<div class="app">
  <header>
    <div class="brand"><span class="logo">▦</span> Tamis <span class="muted ver">{info.version}</span></div>
    {#if screen === 'session' && stats}
      <div class="status">
        <span class="pill backend" title={$t('gui.backend_active')}>{stats.backend} · {stats.interface}</span>
        {#if !stats.layer2}<span class="pill warn" title={$t('cli.no_layer2')}>{$t('gui.no_l2')}</span>{/if}
        {#if stats.promisc}<span class="pill warn">{$t('gui.start.promisc')}</span>{/if}
        <span class="muted">{stats.packets} {$t('gui.pkts')} · {fmtRate(stats.bps)} · {stats.flows} {$t('col.flows').toLowerCase()} · {duration}</span>
        {#if stats.dropped + stats.sourceDrops > 0}<span class="pill warn">{$t('gui.dropped', { n: stats.dropped + stats.sourceDrops })}</span>{/if}
        <span class:live={running} class="dot" title={running ? $t('gui.running') : $t('gui.stopped')}></span>
      </div>
    {/if}
    <div class="spacer"></div>
    {#if screen === 'session'}
      {#if running}
        <button onclick={togglePause}>{paused ? $t('gui.resume') : $t('gui.pause')}</button>
        <button onclick={stop}>{$t('gui.stop')}</button>
      {:else}
        <button onclick={newCapture}>{$t('gui.new')}</button>
      {/if}
      <button onclick={() => save('report')}>{$t('gui.report')}</button>
      <button onclick={() => save('evidence')} disabled={running}>{$t('gui.evidence')}</button>
    {/if}
    <select value={$lang} onchange={(e) => setLang(e.currentTarget.value)} aria-label="Langue / Language">
      {#each info.languages || ['fr', 'nl', 'en'] as l}<option value={l}>{l.toUpperCase()}</option>{/each}
    </select>
  </header>

  {#if message}<div class="message">{message} <button onclick={() => (message = '')}>×</button></div>{/if}

  <main>
    {#if screen === 'start'}
      <StartScreen onstarted={started} />
    {:else}
      <nav>
        {#each tabs as k}
          <button class:active={tab === k} onclick={() => (tab = k)}>
            {$t('tab.' + k)}
            {#if k === 'alerts' && critical}<span class="sev sev-high">{critical}</span>{/if}
            {#if k === 'alerts'}<span class="muted">{alertList.length}</span>{/if}
            {#if k === 'flows'}<span class="muted">{flowList.length}</span>{/if}
            {#if k === 'dns'}<span class="muted">{dnsList.length}</span>{/if}
          </button>
        {/each}
        {#if paused}<span class="pill warn">{$t('gui.paused')}</span>{/if}
        {#if stats?.disabled?.length}<span class="muted small">{$t('report.disabled')} {stats.disabled.join(', ')}</span>{/if}
      </nav>
      <section class="tab">
        {#if tab === 'alerts'}<AlertsTab alerts={alertList} />
        {:else if tab === 'flows'}<FlowsTab flows={flowList} />
        {:else if tab === 'dns'}<DnsTab dns={dnsList} />
        {:else}<NoiseTab {noise} />{/if}
      </section>
    {/if}
  </main>
  <footer class="muted">{$t('gui.footer')}</footer>
</div>

<style>
  .app { display: grid; grid-template-rows: auto auto 1fr auto; height: 100%; }
  header { display: flex; align-items: center; gap: 10px; padding: 8px 14px; background: var(--panel); border-bottom: 1px solid var(--line); }
  .brand { font-weight: 700; font-size: 16px; display: flex; gap: 6px; align-items: baseline; }
  .logo { color: var(--accent); }
  .ver { font-weight: 400; font-size: 12px; }
  .status { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; font-size: 12.5px; }
  .backend { font-weight: 600; }
  .warn { border-color: var(--high); color: var(--high); }
  .spacer { flex: 1; }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); }
  .dot.live { background: var(--ok); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 25%, transparent); }
  .message { padding: 6px 14px; background: color-mix(in srgb, var(--accent) 12%, var(--panel)); border-bottom: 1px solid var(--line); display: flex; justify-content: space-between; align-items: center; white-space: pre-wrap; }
  .message button { padding: 0 8px; }
  main { min-height: 0; display: flex; flex-direction: column; }
  nav { display: flex; gap: 4px; padding: 6px 10px 0; border-bottom: 1px solid var(--line); background: var(--panel); align-items: center; }
  nav button { border: 0; border-bottom: 2px solid transparent; border-radius: 0; background: transparent; padding: 8px 14px; display: flex; gap: 6px; align-items: center; }
  nav button.active { border-bottom-color: var(--accent); font-weight: 600; }
  .tab { flex: 1; min-height: 0; background: var(--panel); }
  footer { padding: 4px 14px; font-size: 11.5px; border-top: 1px solid var(--line); }
  .small { font-size: 12px; margin-left: 8px; }
</style>
