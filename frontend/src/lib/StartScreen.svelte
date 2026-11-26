<script>
  import { onMount, onDestroy } from 'svelte'
  import { api } from './api.js'
  import { t, fmtRate } from './i18n.js'

  let { onstarted } = $props()

  let ifaces = $state([])
  let backends = $state([])
  let selected = $state('')
  let backend = $state('auto')
  let promisc = $state(false)
  let evidence = $state(false)
  let showLegal = $state(false)
  let legalAck = $state(false)
  let error = $state('')
  let busy = $state(false)
  let rates = $state({})
  let prev = {}
  let timer

  async function refresh() {
    try {
      const list = (await api.Interfaces()) || []
      const now = performance.now()
      const r = {}
      for (const i of list) {
        const p = prev[i.guid || i.name]
        if (p) {
          const dt = (now - p.t) / 1000
          r[i.guid || i.name] = dt > 0 ? ((i.rxBytes + i.txBytes - p.b) * 8) / dt : 0
        }
        prev[i.guid || i.name] = { t: now, b: i.rxBytes + i.txBytes }
      }
      rates = r
      ifaces = list.filter((i) => !i.loopback).sort((a, b) => (b.up - a.up) || (b.addresses?.length || 0) - (a.addresses?.length || 0))
      if (!selected && ifaces.length) selected = ifaces.find((i) => i.up)?.guid || ifaces[0].guid || ifaces[0].name
    } catch (e) { error = String(e) }
  }

  onMount(async () => {
    try { backends = (await api.Backends()) || [] } catch (e) { error = String(e) }
    await refresh()
    timer = setInterval(refresh, 1000)
  })
  onDestroy(() => clearInterval(timer))

  function togglePromisc(e) {
    if (e.currentTarget.checked && !legalAck) {
      e.currentTarget.checked = false
      showLegal = true
      return
    }
    promisc = e.currentTarget.checked
  }

  async function acceptLegal() {
    await api.AckLegal()
    legalAck = true
    promisc = true
    showLegal = false
  }

  async function start() {
    error = ''
    busy = true
    try {
      await api.Start({ interface: selected, backend, promisc, evidence })
      onstarted?.()
    } catch (e) { error = String(e) } finally { busy = false }
  }

  async function replay() {
    error = ''
    try { await api.Replay(''); onstarted?.() } catch (e) { error = String(e) }
  }

  const auto = $derived(backends.find((b) => b.available)?.name)
</script>

<div class="start">
  <section class="card">
    <h2>{$t('gui.start.interface')}</h2>
    <div class="ifaces scroll">
      {#each ifaces as i (i.guid || i.name)}
        <label class="iface" class:sel={selected === (i.guid || i.name)} class:down={!i.up}>
          <input type="radio" name="iface" value={i.guid || i.name} bind:group={selected} />
          <div>
            <b>{i.name}</b> {#if !i.up}<span class="pill">{$t('gui.start.down')}</span>{/if}
            <div class="muted">{i.description}</div>
            <div class="mono">{(i.addresses || []).join(', ')}</div>
          </div>
          <div class="rate mono">{fmtRate(rates[i.guid || i.name])}</div>
        </label>
      {:else}
        <p class="muted">{$t('gui.start.no_iface')}</p>
      {/each}
    </div>
  </section>

  <section class="card">
    <h2>{$t('gui.start.backend')}</h2>
    <label class="opt"><input type="radio" bind:group={backend} value="auto" />
      <div><b>{$t('gui.start.auto')}</b> <span class="muted">{auto ? '→ ' + auto : ''}</span>
        <div class="muted">{$t('gui.start.auto_help')}</div></div></label>
    {#each backends as b}
      <label class="opt" class:disabled={!b.available}>
        <input type="radio" bind:group={backend} value={b.name} disabled={!b.available} />
        <div><b>{$t('backend.' + b.name)}</b> {#if b.layer2}<span class="pill">L2</span>{/if}
          <div class="muted">{b.available ? $t('backend.' + b.name + '.help') + (b.detail ? ' — ' + b.detail : '') : $t(b.reason || 'cli.unavailable')}</div>
          {#if b.name === 'npcap' && !b.available}<div class="muted">{$t('gui.start.npcap_hint')}</div>{/if}
        </div>
      </label>
    {/each}

    <h2>{$t('gui.start.options')}</h2>
    <label class="opt"><input type="checkbox" checked={promisc} onchange={togglePromisc} />
      <div><b>{$t('gui.start.promisc')}</b><div class="muted">{$t('gui.start.promisc_help')}</div></div></label>
    <label class="opt"><input type="checkbox" bind:checked={evidence} />
      <div><b>{$t('gui.start.evidence')}</b><div class="muted">{$t('gui.start.evidence_help')}</div></div></label>

    {#if error}<p class="error">{error}</p>{/if}
    <div class="actions">
      <button class="primary" onclick={start} disabled={busy || !selected}>{$t('gui.start.go')}</button>
      <button onclick={replay}>{$t('gui.start.replay')}</button>
    </div>
    <p class="muted small">{$t('gui.start.switched')}</p>
  </section>
</div>

{#if showLegal}
  <div class="modal" role="dialog" aria-modal="true">
    <div class="card">
      <h2>{$t('gui.legal.title')}</h2>
      <p>{$t('legal.short')}</p>
      <p class="muted">{$t('gui.legal.promisc')}</p>
      <div class="actions">
        <button class="primary" onclick={acceptLegal}>{$t('gui.legal.accept')}</button>
        <button onclick={() => (showLegal = false)}>{$t('gui.cancel')}</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .start { display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; padding: 16px; height: 100%; min-height: 0; }
  .card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px; display: flex; flex-direction: column; min-height: 0; }
  h2 { font-size: 14px; margin: 4px 0 10px; }
  h2:not(:first-child) { margin-top: 18px; }
  .ifaces { display: flex; flex-direction: column; gap: 6px; }
  .iface, .opt { display: flex; gap: 10px; align-items: flex-start; padding: 8px 10px; border: 1px solid var(--line); border-radius: 8px; cursor: pointer; }
  .opt { margin-bottom: 6px; }
  .iface.sel { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 8%, transparent); }
  .iface.down { opacity: .6; }
  .iface > div:nth-child(2) { flex: 1; }
  .rate { white-space: nowrap; color: var(--muted); }
  .disabled { opacity: .55; cursor: default; }
  .actions { display: flex; gap: 8px; margin-top: 12px; }
  .error { color: var(--crit); white-space: pre-wrap; }
  .small { font-size: 12px; margin-top: 10px; }
  .modal { position: fixed; inset: 0; background: rgb(0 0 0 / .45); display: grid; place-items: center; z-index: 10; }
  .modal .card { max-width: 520px; }
  @media (max-width: 900px) { .start { grid-template-columns: 1fr; } }
</style>
