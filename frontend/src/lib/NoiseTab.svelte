<script>
  import { t, fmtBytes, lang } from './i18n.js'
  let { noise } = $props()
  const max = $derived(Math.max(1, ...noise.map((n) => n.perMin)))
</script>

<div class="scroll wrap">
  <p class="muted help">{$t('gui.noise.help')}</p>
  <table>
    <thead><tr><th>{$t('col.source')}</th><th>{$t('col.protocol')}</th><th>{$t('col.per_min')}</th><th></th><th>{$t('col.packets')}</th><th>{$t('col.detail')}</th></tr></thead>
    <tbody>
      {#each noise as n (n.source + n.protocol + n.mac)}
        <tr>
          <td class="mono">{n.source}{#if n.mac}<div class="muted small">{n.mac}</div>{/if}</td>
          <td><span class="pill">{n.protocol}</span></td>
          <td class="num">{n.perMin.toFixed(0)}</td>
          <td class="bar"><div style="width:{(100 * n.perMin) / max}%"></div></td>
          <td class="num">{n.packets} <span class="muted small">{fmtBytes(n.bytes, $lang)}</span></td>
          <td class="mono small">{n.detail || ''}</td>
        </tr>
      {:else}<tr><td colspan="6" class="muted">{$t('report.no_noise')}</td></tr>{/each}
    </tbody>
  </table>
</div>

<style>
  .wrap { height: 100%; }
  .help { padding: 8px 10px; margin: 0; }
  .bar { width: 25%; }
  .bar div { height: 8px; border-radius: 4px; background: var(--accent); min-width: 2px; }
  .small { font-size: 11.5px; }
</style>
