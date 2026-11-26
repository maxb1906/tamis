<script>
  import { t, fmtBytes, fmtTime } from './i18n.js'
  import { lang } from './i18n.js'

  let { flows } = $props()
  let query = $state('')
  let proc = $state(null)

  const procs = $derived.by(() => {
    const m = new Map()
    for (const f of flows) {
      const k = (f.process || '?') + '|' + (f.pid || 0)
      let p = m.get(k)
      if (!p) { p = { key: k, process: f.process, pid: f.pid, service: f.service, publisher: f.publisher, exe: f.exe, flows: 0, out: 0, inb: 0, dests: new Map() }; m.set(k, p) }
      p.flows++; p.out += f.bytesOut; p.inb += f.bytesIn
      const d = f.sni || f.domain || f.server
      p.dests.set(d, (p.dests.get(d) || 0) + f.bytesOut + f.bytesIn)
    }
    return [...m.values()].sort((a, b) => b.out + b.inb - a.out - a.inb)
  })

  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase()
    return flows
      .filter((f) => !proc || (f.process || '?') + '|' + (f.pid || 0) === proc)
      .filter((f) => !q || [f.client, f.server, f.domain, f.sni, f.process, f.ja4, f.serverPort].join(' ').toLowerCase().includes(q))
      .sort((a, b) => b.bytesIn + b.bytesOut - a.bytesIn - a.bytesOut)
      .slice(0, 500)
  })
  const topDests = (m) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map((e) => e[0]).join(', ')
</script>

<div class="wrap">
  <div class="procs scroll">
    <table>
      <thead><tr><th>{$t('col.process')}</th><th>{$t('col.flows')}</th><th>{$t('col.out')}</th><th>{$t('col.in')}</th></tr></thead>
      <tbody>
        <tr class:sel={!proc} onclick={() => (proc = null)}><td><b>{$t('gui.flows.all')}</b></td><td class="num">{flows.length}</td><td></td><td></td></tr>
        {#each procs as p (p.key)}
          <tr class:sel={proc === p.key} onclick={() => (proc = p.key)} title={p.exe || ''}>
            <td>{#if p.process}<b>{p.process}</b> <span class="muted">{p.pid}</span>{:else}<span class="muted">{$t('proc.unknown')}</span>{/if}
              {#if p.service}<div class="muted small">{p.service}</div>{/if}
              {#if p.publisher}<div class="muted small">{p.publisher}</div>{/if}
              <div class="muted small mono">{topDests(p.dests)}</div></td>
            <td class="num">{p.flows}</td><td class="num">{fmtBytes(p.out, $lang)}</td><td class="num">{fmtBytes(p.inb, $lang)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="flows">
    <div class="toolbar"><input type="search" placeholder={$t('gui.search')} bind:value={query} /></div>
    <div class="scroll">
      <table>
        <thead><tr><th>{$t('col.proto')}</th><th>{$t('col.server')}</th><th>{$t('col.name')}</th><th>TLS</th><th>{$t('col.process')}</th><th>{$t('col.out')}</th><th>{$t('col.in')}</th><th>{$t('col.time')}</th></tr></thead>
        <tbody>
          {#each shown as f (f.id)}
            <tr class:ended={f.ended}>
              <td>{f.proto}</td>
              <td class="mono">{f.server}:{f.serverPort}<div class="muted small">{f.client}:{f.clientPort}</div></td>
              <td class="mono">{f.sni || f.domain || ''}{#if f.alpn}<div class="muted small">{f.alpn}</div>{/if}</td>
              <td>{f.tlsVersion || ''}{#if f.ja4}<div class="muted small mono">{f.ja4}</div>{/if}</td>
              <td>{f.process || ''}</td>
              <td class="num">{fmtBytes(f.bytesOut, $lang)}</td><td class="num">{fmtBytes(f.bytesIn, $lang)}</td>
              <td class="muted">{fmtTime(f.last)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </div>
</div>

<style>
  .wrap { display: grid; grid-template-columns: minmax(280px, 1fr) 2fr; height: 100%; min-height: 0; }
  .procs { border-right: 1px solid var(--line); }
  .procs tr { cursor: pointer; }
  tr.sel { background: color-mix(in srgb, var(--accent) 12%, transparent); }
  .flows { display: flex; flex-direction: column; min-height: 0; }
  .flows .scroll { flex: 1; }
  .toolbar { padding: 8px; border-bottom: 1px solid var(--line); display: flex; }
  .toolbar input { flex: 1; }
  .small { font-size: 11.5px; }
  tr.ended { opacity: .65; }
</style>
