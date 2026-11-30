/**
 * vuln-lab-toggle 客户端半（零构建，照 dsh-plugin-memory 的格式）：
 * 在设置页注册「漏洞复现扩展」区块 —— 一个总开关 + 当前可用技能清单。
 *
 * 数据通道：直连插件自建的 HTTP 路由 /api/vuln-lab/config（GET 读 / POST 写），
 * 写入后 host 侧立即热应用，无需重启。
 */
window.__ModuleLoader__.load({
  id: 'vuln-lab-toggle',
  factory: (require) => {
    const module = { exports: {} }
    const exports = module.exports
    const React = require('react')
    const CONFIG_URL = '/api/vuln-lab/config'
    const UNINSTALL_URL = '/api/vuln-lab/uninstall'
    const SKILLS_DIR_DEFAULT = '~/vuln-lab/.dsh/skills'

    /** 与 DSH 主题变量对齐的开关（照 memory 插件的 Toggle）。 */
    function Toggle({ checked, disabled, onChange, label }) {
      return React.createElement('button', {
        type: 'button',
        role: 'switch',
        'aria-checked': checked,
        'aria-label': label,
        disabled,
        onClick: () => onChange(!checked),
        style: {
          position: 'relative',
          width: '40px',
          height: '22px',
          borderRadius: '11px',
          border: 'none',
          cursor: disabled ? 'not-allowed' : 'pointer',
          background: checked
            ? 'var(--dsw-alias-state-business-primary, #4f6ef7)'
            : 'var(--dsw-alias-bg-layer-3, #555)',
          transition: 'background 120ms ease',
          flexShrink: 0,
        },
      }, React.createElement('span', {
        style: {
          position: 'absolute',
          top: '3px',
          left: checked ? '21px' : '3px',
          width: '16px',
          height: '16px',
          borderRadius: '50%',
          background: '#fff',
          transition: 'left 120ms ease',
        },
      }))
    }

    function VulnLabSection(props) {
      const [cfg, setCfg] = React.useState(null)
      const [busy, setBusy] = React.useState(false)
      const [err, setErr] = React.useState(null)
      const [confirmUninstall, setConfirmUninstall] = React.useState(false)
      const [uninstalled, setUninstalled] = React.useState(null)
      const t = typeof props?.t === 'function' ? props.t : (k) => ({ title: '漏洞复现扩展', on: '已开启', off: '已关闭' }[k] || k)

      const load = React.useCallback(async () => {
        try {
          const r = await fetch(CONFIG_URL)
          if (!r.ok) throw new Error(`HTTP ${r.status}`)
          setCfg(await r.json())
          setErr(null)
        } catch (e) { setErr(e instanceof Error ? e.message : String(e)) }
      }, [])

      React.useEffect(() => { load() }, [load])

      const flip = async (enabled) => {
        setBusy(true)
        try {
          const r = await fetch(CONFIG_URL, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ enabled }),
          })
          if (!r.ok) throw new Error(`HTTP ${r.status}`)
          setCfg(await r.json())
          setErr(null)
        } catch (e) { setErr(e instanceof Error ? e.message : String(e)) }
        finally { setBusy(false) }
      }

      const labelStyle = { color: 'var(--dsw-alias-label-primary, inherit)', fontSize: '14px', fontWeight: 500 }
      const descStyle = { color: 'var(--dsw-alias-label-tertiary, #888)', fontSize: '12px', lineHeight: 1.5 }
      const btnStyle = (danger) => ({
        appearance: 'none', border: '1px solid ' + (danger ? 'var(--dsw-alias-state-danger, #e5484d)' : 'var(--dsw-alias-border-l2, rgba(128,128,128,0.35))'),
        background: danger ? 'var(--dsw-alias-state-danger, #e5484d)' : 'transparent',
        color: danger ? '#fff' : 'inherit', borderRadius: '6px', padding: '4px 12px', fontSize: '12px', cursor: 'pointer',
      })
      const cardStyle = {
        display: 'flex', alignItems: 'center', gap: '12px',
        padding: '12px 14px', borderRadius: '8px',
        border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.3))',
        background: 'var(--dsw-alias-bg-layer-1, transparent)',
      }

      return React.createElement('div', { 'data-vuln-lab-panel': '', style: { padding: '8px 0', display: 'flex', flexDirection: 'column', gap: '12px', maxWidth: '640px' } },
        React.createElement('h3', { style: { margin: 0, fontSize: '16px', ...labelStyle } }, t('title')),
        err && React.createElement('div', { role: 'alert', style: { ...descStyle, color: 'var(--dsw-alias-state-danger, #e5484d)' } }, `配置读取失败：${err}`),
        React.createElement('div', { style: cardStyle },
          React.createElement(Toggle, { checked: cfg ? cfg.enabled : true, disabled: busy || !cfg, onChange: flip, label: t('title') }),
          React.createElement('div', { style: { display: 'flex', flexDirection: 'column', gap: '2px' } },
            React.createElement('span', { style: labelStyle }, cfg?.enabled ? t('on') : t('off')),
            React.createElement('span', { style: descStyle },
              '开启后，会话可使用 11 个漏洞复现技能：四阶段编排（vuln-env-build）+ 执行手册（vuln-server-ops）+ 9 个 Mantis 方法论。关闭后立即从技能目录消失，无需重启。'),
          ),
        ),
        React.createElement('div', { style: descStyle },
          `技能目录：${cfg?.skillsDir || SKILLS_DIR_DEFAULT}　·　改 SKILL.md 即时生效；开关状态保存在 ~/.dsh/vuln-lab.json`),
        uninstalled
          ? React.createElement('div', { role: 'status', style: { ...cardStyle, borderColor: 'var(--dsw-alias-state-success, #16a34a)' } },
              React.createElement('div', { style: { display: 'flex', flexDirection: 'column', gap: '6px' } },
                React.createElement('span', { style: labelStyle }, '✅ 已卸载'),
                React.createElement('span', { style: descStyle }, '两个插件已从 desktop profile 移除，ssh 配置已还原。请重启 DeepSeek Harness，本面板和命令会随之消失。'),
                React.createElement('pre', { style: { ...descStyle, whiteSpace: 'pre-wrap', margin: 0, fontSize: '11px' } }, uninstalled),
              ))
          : confirmUninstall
          ? React.createElement('div', { role: 'alertdialog', style: { ...cardStyle, borderColor: 'var(--dsw-alias-state-danger, #e5484d)' } },
              React.createElement('div', { style: { display: 'flex', flexDirection: 'column', gap: '6px', flex: 1 } },
                React.createElement('span', { style: labelStyle }, '确认卸载 vuln-lab？'),
                React.createElement('span', { style: descStyle }, '会移除两个插件、删除「漏洞复现模式」预设和 /vuln-lab 命令、还原 ~/.ssh/config。保留 ~/vuln-lab 数据（可用 install.sh 重装）。需要重启客户端。'),
              ),
              React.createElement('div', { style: { display: 'flex', gap: '8px' } },
                React.createElement('button', { type: 'button', style: btnStyle(false), onClick: () => setConfirmUninstall(false) }, '取消'),
                React.createElement('button', { type: 'button', style: btnStyle(true), disabled: busy, onClick: async () => {
                  setBusy(true)
                  try {
                    const r = await fetch(UNINSTALL_URL, { method: 'POST' })
                    const j = await r.json().catch(() => ({}))
                    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`)
                    setUninstalled(j.output || '完成'); setConfirmUninstall(false); setErr(null)
                  } catch (e) { setErr(e instanceof Error ? e.message : String(e)); setConfirmUninstall(false) }
                  finally { setBusy(false) }
                } }, busy ? '卸载中…' : '确认卸载'),
              ))
          : React.createElement('div', { style: { ...descStyle, display: 'flex', alignItems: 'center', gap: '12px' } },
              React.createElement('span', null, '不想要了？'),
              React.createElement('button', { type: 'button', style: btnStyle(false), disabled: busy, onClick: () => setConfirmUninstall(true) }, '卸载 vuln-lab'),
            ),
      )
    }

    function apply(ctx) {
      try {
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'vuln-lab',
          order: 90,
          label: () => '漏洞复现扩展',
        }, VulnLabSection))
      } catch {
        // 宿主 slot 契约不兼容时静默；host 侧技能 provider 不受影响
      }
    }
    exports.apply = apply
    exports.inject = ['slots']
    return module.exports
  },
})
