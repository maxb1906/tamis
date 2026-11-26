<script>
  import { t, fmtTime } from './i18n.js'
  let { dns } = $props()
  let query = $state('')
  let transport = $state('')
  let onlyNX = $state(false)
  const transports = $derived([...new Set(dns.map((d) => d.transport))].sort())
  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase()
    return dns
      .filter((d) => !transport || d.transport === transport)
      .filter((d) => !onlyNX || d.nxdomain > 0)
      .filter((d) => !q || [d.name, ...(d.answers || []), ...(d.clients || []), ...(d.processes || [])].join(' ').toLowerCase().includes(q))
      .sort((a, b) => (b.last > a.last ? 1 : -1))
      .slice(0, 1000)
  })
</script>

<div class="wrap">
  <div class="toolbar">
    <input type="search" placeholder={$t('gui.search')} bind:value={query} />
    <select bind:value={transport}><option value="">{$t('gui.dns.all')}</option>{#each transports as tr}<option>{tr}</option>{/each}</select>
    <label><input type="checkbox" bind:checked={onlyNX} /> NXDOMAIN</label>
    <span class="muted">{$t('gui.dns.count', { n: dns.length })}</span>
  </div>
  <div class="scroll">
    <table>
      <thead><tr><th>{$t('col.name')}</th><th>{$t('col.type')}</th><th>{$t('col.transport')}</th><th>{$t('col.queries')}</th><th>{$t('col.rcode')}</th><th>{$t('col.answers')}</th><th>{$t('col.clients')}</th><th>{$t('col.process')}</th><th>{$t('col.time')}</th></tr></thead>
      <tbody>
        {#each shown as d (d.name + d.type + d.transport)}
          <tr class:nx={d.nxdomain > 0}>
            <td class="mono">{d.name}</td><td>{d.type}</td><td><span class="pill">{d.transport}</span></td>
            <td class="num">{d.queries}/{d.responses}</td><td>{d.rcode || ''}</td>
            <td class="mono small">{(d.answers || []).join(', ')}</td>
            <td class="mono small">{(d.clients || []).join(', ')}</td>
            <td>{(d.processes || []).join(', ')}</td>
            <td class="muted">{fmtTime(d.last)}</td>
          </tr>
        {:else}<tr><td colspan="9" class="muted">{$t('report.no_dns')}</td></tr>{/each}
      </tbody>
    </table>
  </div>
</div>

<style>
  .wrap { display: flex; flex-direction: column; height: 100%; min-height: 0; }
  .wrap .scroll { flex: 1; }
  .toolbar { display: flex; gap: 10px; padding: 8px; border-bottom: 1px solid var(--line); align-items: center; }
  .toolbar input[type=search] { flex: 1; }
  .small { font-size: 12px; }
  tr.nx td:first-child { color: var(--high); }
</style>
