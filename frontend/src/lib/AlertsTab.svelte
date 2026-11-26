<script>
  import { api } from './api.js'
  import { t, fmtTime } from './i18n.js'

  let { alerts } = $props()

  const levels = ['critical', 'high', 'medium', 'low', 'info']
  const rank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }
  let minSev = $state('info')
  let query = $state('')
  let selectedId = $state(null)
  let layers = $state([])

  const list = $derived.by(() => {
    const q = query.trim().toLowerCase()
    return alerts
      .filter((a) => rank[a.severity] >= rank[minSev])
      .filter((a) => !q || (a.title + ' ' + (a.flow || '') + ' ' + (a.process || '') + ' ' + a.evidence?.map((e) => e.value).join(' ')).toLowerCase().includes(q))
      .sort((a, b) => rank[b.severity] - rank[a.severity] || b.id - a.id)
      .slice(0, 1000)
  })
  const selected = $derived(alerts.find((a) => a.id === selectedId))
  const counts = $derived(Object.fromEntries(levels.map((l) => [l, alerts.filter((a) => a.severity === l).length])))

  async function pick(a) {
    selectedId = a.id
    layers = []
    try { layers = (await api.Dissect(a.id)) || [] } catch { layers = [] }
  }
</script>

<div class="split">
  <div class="left">
    <div class="toolbar">
      <select bind:value={minSev} aria-label={$t('gui.filter.severity')}>
        {#each levels.slice().reverse() as l}<option value={l}>≥ {$t('severity.' + l)}</option>{/each}
      </select>
      <input type="search" placeholder={$t('gui.search')} bind:value={query} />
      <span class="counts">
        {#each levels as l}{#if counts[l]}<span class="sev sev-{l}">{counts[l]}</span> {/if}{/each}
      </span>
    </div>
    <div class="scroll list">
      {#each list as a (a.id)}
        <button class="row" class:sel={a.id === selectedId} onclick={() => pick(a)}>
          <span class="sev sev-{a.severity}">{$t('severity.' + a.severity)}</span>
          <span class="title">{a.title}</span>
          <span class="muted meta">{fmtTime(a.time)}{a.count > 1 ? ' ×' + a.count : ''}{a.process ? ' · ' + a.process : ''}</span>
        </button>
      {:else}
        <p class="muted empty">{$t('gui.alerts.none')}</p>
      {/each}
    </div>
  </div>
  <div class="right scroll">
    {#if selected}
      <h2><span class="sev sev-{selected.severity}">{$t('severity.' + selected.severity)}</span> {selected.title}</h2>
      <p class="muted">{fmtTime(selected.time)} · {selected.detector}{selected.count > 1 ? ' · ' + $t('report.occurrences', { n: selected.count }) + ' · ' + $t('report.last_seen') + ' ' + fmtTime(selected.lastSeen) : ''}</p>
      <p>{selected.explain}</p>
      <p class="fix"><b>{$t('report.fix')}</b> {selected.fix}</p>
      <h3>{$t('gui.alerts.evidence')}</h3>
      <dl>
        {#if selected.flow}<dt>{$t('field.flow')}</dt><dd class="mono">{selected.flow}</dd>{/if}
        {#if selected.process}<dt>{$t('col.process')}</dt><dd>{selected.process}{selected.pid ? ' (PID ' + selected.pid + ')' : ''}</dd>{/if}
        {#each selected.evidence || [] as e}<dt>{$t('field.' + e.name)}</dt><dd class="mono">{e.value}</dd>{/each}
      </dl>
      {#if layers.length}
        <h3>{$t('gui.alerts.packet')}</h3>
        <p class="muted small">{$t('gui.alerts.packet_help')}</p>
        {#each layers as l}
          <details open>
            <summary>{l.name}</summary>
            <table><tbody>
              {#each l.fields as f}<tr><td class="muted">{f.name}</td><td class="mono">{f.value}</td></tr>{/each}
            </tbody></table>
          </details>
        {/each}
      {/if}
    {:else}
      <p class="muted empty">{$t('gui.alerts.pick')}</p>
    {/if}
  </div>
</div>

<style>
  .split { display: grid; grid-template-columns: minmax(360px, 1fr) minmax(360px, 1fr); height: 100%; min-height: 0; }
  .left { display: flex; flex-direction: column; min-height: 0; border-right: 1px solid var(--line); }
  .toolbar { display: flex; gap: 8px; padding: 8px; align-items: center; border-bottom: 1px solid var(--line); }
  .toolbar input { flex: 1; }
  .list { flex: 1; }
  .row { display: grid; grid-template-columns: auto 1fr; gap: 2px 8px; width: 100%; text-align: left; border: 0; border-bottom: 1px solid var(--line); border-radius: 0; background: transparent; padding: 8px 10px; }
  .row.sel { background: color-mix(in srgb, var(--accent) 12%, transparent); }
  .row .meta { grid-column: 2; font-size: 12px; }
  .right { padding: 14px 18px; }
  h2 { font-size: 15px; margin: 0 0 4px; }
  h3 { font-size: 13px; margin: 18px 0 6px; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 3px 14px; margin: 0; }
  dt { color: var(--muted); } dd { margin: 0; word-break: break-all; }
  details { border: 1px solid var(--line); border-radius: 6px; margin-bottom: 6px; padding: 4px 8px; }
  summary { font-weight: 600; cursor: pointer; }
  .empty { padding: 20px; }
  .small { font-size: 12px; }
  .fix { background: var(--panel2); border-radius: 6px; padding: 8px 10px; }
</style>
