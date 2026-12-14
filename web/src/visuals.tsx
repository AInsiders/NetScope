import { useId, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import {
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
  Globe2,
  Maximize2,
  ShieldBan,
  TriangleAlert,
  TrendingDown,
  TrendingUp,
} from 'lucide-react'
import { bytes, count, country, go, time, useApp, type Bucket, type Destination } from './data'
import { Flag, IconButton, Panel, Empty } from './ui'
import { land } from './land'

// A monotone cubic interpolator preserves the observed peaks.
function smooth(values: number[], w: number, h: number, max: number) {
  if (values.length < 2) return ''
  const dx = w / (values.length - 1)
  const y = values.map((v) => h - (v * h) / max)
  const delta = y.slice(1).map((v, i) => v - y[i])
  const tangent = y.map((_, i) => {
    if (i === 0) return delta[0]
    if (i === y.length - 1) return delta[i - 1]
    const a = delta[i - 1],
      b = delta[i]
    return a * b <= 0 ? 0 : (2 * a * b) / (a + b)
  })
  let path = 'M0 ' + y[0].toFixed(2)
  for (let i = 1; i < y.length; i++) {
    path +=
      ' C' +
      ((i - 2 / 3) * dx).toFixed(2) +
      ' ' +
      (y[i - 1] + tangent[i - 1] * 0.34).toFixed(2) +
      ',' +
      ((i - 1 / 3) * dx).toFixed(2) +
      ' ' +
      (y[i] - tangent[i] * 0.34).toFixed(2) +
      ',' +
      (i * dx).toFixed(2) +
      ' ' +
      y[i].toFixed(2)
  }
  return path
}
function area(id: string, path: string, color: string, w: number, h: number, alpha = 0.22, thickness = 2) {
  return (
    <g>
      <defs>
        <linearGradient id={id} x1="0%" x2="0%" y1="0%" y2="100%">
          <stop offset="0%" stopColor={color} stopOpacity={alpha} />
          <stop offset="100%" stopColor={color} stopOpacity=".003" />
        </linearGradient>
      </defs>
      <path d={path + ' L' + w + ' ' + h + ' L0 ' + h + ' Z'} fill={'url(#' + id + ')'} />
      <path
        d={path}
        stroke={color}
        strokeWidth={thickness}
        vectorEffect="non-scaling-stroke"
        fill="none"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </g>
  )
}
function Spark({ k, list }: { k: keyof Bucket; list: Bucket[] }) {
  const id = useId().replaceAll(':', '')
  const points: number[] = []
  for (let i = 0; i < list.length; i += 4) points.push(list.slice(i, i + 4).reduce((v, b) => v + b[k], 0))
  const min = Math.min(...points) * 0.92
  const vals = points.map(
    (n, i) => n * 0.62 + (points[i - 1] ?? n) * 0.19 + (points[i + 1] ?? n) * 0.19 - min,
  )
  const path = smooth(vals, 110, 42, Math.max(...vals, 1))
  return (
    <svg className="spark" viewBox="0 -3 110 47" preserveAspectRatio="none" aria-hidden="true">
      {area('spark' + id, path, 'currentColor', 110, 42, 0.26, 1.65)}
    </svg>
  )
}

const metrics = [
  { key: 'in', name: 'Inbound traffic', icon: ArrowDownLeft, color: 'teal' },
  { key: 'out', name: 'Outbound traffic', icon: ArrowUpRight, color: 'blue' },
  { key: 'threats', name: 'Threats detected', icon: TriangleAlert, color: 'red' },
  { key: 'blocked', name: 'Blocked connections', icon: ShieldBan, color: 'orange' },
] as const
const comparison: Record<number, string> = {
  300: 'prev. 5 min',
  900: 'prev. 15 min',
  3600: 'last hour',
  21600: 'prev. 6 hrs',
  86400: 'yesterday',
}
export function Summary() {
  const { overview: o } = useApp()
  return (
    <div className="summary">
      {metrics.map(({ key: k, name, icon: Icon, color }) => {
        const n = o.total[k],
          p = o.previous[k]
        const volume = k === 'in' || k === 'out'
        const [value, unit] = volume ? bytes(n, true).split(' ') : [count(n), '']
        const delta = p ? (100 * (n - p)) / p : 0
        const Trend = delta > 0 ? TrendingUp : TrendingDown
        const positive = volume ? delta > 0 : delta < 0
        return (
          <button
            key={k}
            className={'panel metric ' + color}
            onClick={() =>
              k === 'threats'
                ? go('alerts', { review: 'all' })
                : go(
                    'traffic',
                    k === 'blocked'
                      ? { verdict: 'blocked' }
                      : { direction: k === 'in' ? 'inbound' : 'outbound' },
                  )
            }
            title={
              'View ' + name.toLowerCase() + '. Previous period: ' + (volume ? bytes(p, true) : count(p))
            }
          >
            <span className="metric-head">
              <span className="metric-symbol">
                <Icon size={17} strokeWidth={2.2} />
              </span>
              {o.system.demo
                ? name
                : k === 'blocked'
                  ? 'Reported blocks'
                  : k === 'threats'
                    ? 'Threat alerts'
                    : name}
            </span>
            <span className="metric-number">
              {value}
              {unit && <span> {unit}</span>}
            </span>
            <span className="metric-bottom">
              {!p && n ? (
                'No prior activity'
              ) : (
                <>
                  <span className={!delta ? '' : positive ? 'up' : 'down'}>
                    {!!delta && <Trend size={14} strokeWidth={2.3} />}
                    {delta ? Math.abs(delta).toFixed(1) : '0'}%
                  </span>{' '}
                  vs {comparison[o.span]}
                </>
              )}
            </span>
            <Spark k={k} list={o.buckets} />
          </button>
        )
      })}
    </div>
  )
}
function niceStep(n: number) {
  if (n <= 0) return 1
  const pow = 10 ** Math.floor(Math.log10(n))
  for (const f of [1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 7, 8, 10]) {
    if (f * pow >= n) return f * pow
  }
  return n
}
export function TrafficChart() {
  const { overview: o } = useApp()
  const [hover, setHover] = useState<number | null>(null)
  const [shown, toggle] = useState({ in: true, out: true })
  const [unit, setUnit] = useState<'Mbps' | 'MB/s'>('Mbps')
  const colors = { in: 'var(--teal)', out: 'var(--blue)' }
  const idx = useId().replaceAll(':', '')
  const size = o.buckets.length
  const values = (k: 'in' | 'out') =>
    o.buckets.map((b) => ((b[k] / (o.span / size)) * (unit === 'Mbps' ? 8 : 1)) / 1e6)
  const series = { in: values('in'), out: values('out') }
  const maxValue = Math.max(...(shown.in ? series.in : []), ...(shown.out ? series.out : []), 0)
  const step = niceStep((maxValue * 1.03) / 4),
    max = step * 4
  const categories = ['in', 'out'] as const
  const x = (n: number) => (n / (size - 1)) * 100 + '%'
  const y = (n: number) => (1 - n / max) * 100 + '%'
  const nearest = (clientX: number, box: DOMRect) =>
    Math.max(0, Math.min(size - 1, Math.round(((clientX - box.left) / box.width) * (size - 1))))
  const fmt = (n: number) =>
    n === 0 ? '0' : n < 0.01 ? n.toPrecision(1) : String(+n.toFixed(max < 1 ? 3 : 2))
  return (
    <Panel
      title="Traffic activity"
      className="chart-panel"
      aside={
        <div className="chart-options">
          {categories.map((k) => (
            <button
              key={k}
              aria-pressed={shown[k]}
              className={'legend-key ' + k}
              onClick={() =>
                toggle((prev) => {
                  const other = k === 'in' ? 'out' : 'in'
                  if (!prev[other] && prev[k]) return { in: true, out: true }
                  return { ...prev, [k]: !prev[k] }
                })
              }
            >
              <i />
              {k === 'in' ? 'Inbound' : 'Outbound'}
            </button>
          ))}
          <button
            className="unit"
            title="Change throughput units"
            onClick={() => setUnit(unit === 'Mbps' ? 'MB/s' : 'Mbps')}
          >
            {unit}
          </button>
        </div>
      }
    >
      <div className="chart-frame">
        <div className="axis-y">
          {[4, 3, 2, 1, 0].map((v) => (
            <span key={v}>{fmt(v * step)}</span>
          ))}
        </div>
        <div
          className="plot"
          tabIndex={0}
          role="img"
          aria-label={'Throughput in ' + unit + '. Use arrow keys to inspect intervals.'}
          onPointerMove={(e) => setHover(nearest(e.clientX, e.currentTarget.getBoundingClientRect()))}
          onPointerLeave={() => setHover(null)}
          onBlur={() => setHover(null)}
          onKeyDown={(e) => {
            if (e.key === 'ArrowLeft') setHover(Math.max(0, (hover ?? size) - 1))
            if (e.key === 'ArrowRight') setHover(Math.min(size - 1, (hover ?? -1) + 1))
            if (e.key === 'Escape') setHover(null)
          }}
        >
          <div className="gridlines">
            {[0, 1, 2, 3, 4].map((i) => (
              <i key={i} />
            ))}
          </div>
          <svg viewBox="0 0 800 208" preserveAspectRatio="none">
            {categories.map(
              (k) =>
                shown[k] && (
                  <g key={k}>
                    {area(
                      'line' + idx + k,
                      smooth(series[k], 800, 208, max),
                      colors[k],
                      800,
                      208,
                      k === 'in' ? 0.23 : 0.21,
                      2.1,
                    )}
                  </g>
                ),
            )}
          </svg>
          <div className="axis-x">
            {[0, 1, 2, 3, 4, 5, 6].map((i) => (
              <span key={i}>{time(o.buckets.at(-1)!.ts - ((6 - i) * o.span * 1000) / 6, o.span < 900)}</span>
            ))}
          </div>
          {hover !== null && (
            <>
              <div className="hairline" style={{ left: x(hover) }} />
              {categories.map(
                (k) =>
                  shown[k] && (
                    <span
                      className="chart-marker"
                      key={k}
                      style={{ left: x(hover), top: y(series[k][hover]), background: colors[k] }}
                    />
                  ),
              )}
              <div
                className="graph-tip"
                style={{
                  left: x(hover),
                  transform: hover > size / 2 ? 'translateX(calc(-100% - 10px))' : 'translateX(10px)',
                }}
              >
                <b>{time(o.buckets[hover].ts)}</b>
                {categories.map(
                  (k) =>
                    shown[k] && (
                      <span key={k}>
                        <i style={{ background: colors[k] }} />
                        {k === 'in' ? 'Inbound' : 'Outbound'}{' '}
                        <strong>
                          {fmt(series[k][hover])} {unit}
                        </strong>
                      </span>
                    ),
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </Panel>
  )
}
function xy(p: { lon: number; lat: number }) {
  return [(p.lon + 180) * 2, (84 - p.lat) * 2.2]
}
function pointColor(d: Destination) {
  return d.blocked > d.total * 0.25 ? '#ff716e' : d.alerts > d.total * 0.4 ? '#ffb354' : '#27e2c3'
}
function MapCanvas({ large }: { large: boolean }) {
  const { overview: o, system: s } = useApp()
  const ref = useRef<SVGSVGElement>(null)
  const [selected, set] = useState<string>('')
  const [x, y] = s.home ? xy(s.home) : [0, 0]
  const nodes = o.locations.slice(0, large ? 220 : 55)
  const key = (d: Destination) => d.country + d.city + d.lat + d.lon
  const selectedPoint = nodes.find((d) => key(d) === selected)
  const id = useId().replaceAll(':', '')
  const clicked = (d: Destination) => go('traffic', { country: d.country })
  return (
    <div className="world">
      <svg
        viewBox="0 0 720 318"
        preserveAspectRatio={large ? 'xMidYMid meet' : 'none'}
        ref={ref}
        role="group"
        aria-label="World map of traffic locations"
      >
        <defs>
          <radialGradient id={'halo' + id}>
            <stop stopColor="#26e8ca" stopOpacity=".24" />
            <stop offset="100%" stopColor="#12bfaa" stopOpacity="0" />
          </radialGradient>
        </defs>
        <path d={land} fill="none" stroke="#41566c" strokeWidth="3.35" strokeLinecap="round" />
        {s.home && <circle cx={x} cy={y} r={110} fill={'url(#halo' + id + ')'} />}
        {s.home &&
          nodes.map((d, i) => {
            const [endX, endY] = xy(d)
            const dist = Math.hypot(endX - x, endY - y)
            if (dist < 8) return null
            const top = Math.max(-12, Math.min(y, endY) - Math.min(dist * 0.32, 76 + (i % 4) * 12))
            const path =
              'M' +
              x +
              ',' +
              y +
              ' Q' +
              ((x + endX) / 2 + (endY - y) * 0.18) +
              ',' +
              top +
              ' ' +
              endX +
              ',' +
              endY
            const active = selected === key(d)
            return (
              <g key={key(d)}>
                <path
                  d={path}
                  fill="none"
                  stroke={pointColor(d)}
                  strokeWidth={active ? 2.7 : 1.7}
                  opacity={active ? 0.97 : selected ? 0.13 : d.blocked ? 0.85 : 0.68}
                />
                {i % 4 === 1 && (
                  <circle r="2.3" opacity=".93" fill={pointColor(d)} className="traveler">
                    <animateMotion
                      dur={3 + i * 0.16 + 's'}
                      begin={-i / 2 + 's'}
                      repeatCount="indefinite"
                      path={path}
                    />
                  </circle>
                )}
              </g>
            )
          })}
        {nodes.map((d) => {
          const [x, y] = xy(d)
          const color = pointColor(d)
          return (
            <g
              transform={'translate(' + x + ' ' + y + ')'}
              key={key(d)}
              tabIndex={0}
              role="button"
              aria-label={'Filter traffic from ' + (d.city || country(d.country))}
              onPointerEnter={() => set(key(d))}
              onFocus={() => set(key(d))}
              onPointerLeave={() => set('')}
              onBlur={() => set('')}
              onClick={() => clicked(d)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') clicked(d)
              }}
              className="map-pin"
            >
              <circle r={13} fill={color} fillOpacity=".09" />
              <circle r={8} fill={color} fillOpacity=".27" />
              <circle r={selected === key(d) ? 6 : 4} fill={color} />
            </g>
          )
        })}
        {s.home && (
          <g transform={'translate(' + x + ' ' + y + ')'} className="home-pin">
            <circle r={23} fill="#25e4ca" opacity=".12" />
            <circle r={14} fill="#19dcc0" opacity=".23" />
            <circle r={9} stroke="#39e6cc" strokeWidth="2" fill="#107d72" />
            <circle r={5} fill="#edfffb" />
          </g>
        )}
      </svg>
      {selectedPoint && (
        <div className="map-tip">
          <b>
            <Flag code={selectedPoint.country} />
            {selectedPoint.city || country(selectedPoint.country)}
          </b>
          {count(selectedPoint.total)} {selectedPoint.total === 1 ? 'record' : 'records'} ·{' '}
          {bytes(selectedPoint.bytes)}
        </div>
      )}
      {!nodes.length && (
        <div className="map-empty">
          {s.geo ? 'No mapped connections yet' : 'Connect a local GeoIP City database in setup.'}
        </div>
      )}
    </div>
  )
}

function TopPeers() {
  const { overview, device } = useApp()
  const most = overview.peers[0]?.total || 1
  return (
    <Panel
      className="top-peers map-panel"
      title="Most active peers"
      aside={
        <button className="inline-action" onClick={device}>
          Map setup <ArrowRight size={14} />
        </button>
      }
    >
      {!overview.peers.length ? (
        <Empty icon={<Globe2 />} title="Waiting for traffic">
          The busiest remote IPs will appear here.
        </Empty>
      ) : (
        <div className="peer-bars">
          {overview.peers.map((p) => (
            <button key={p.ip} onClick={() => go('traffic', { remote: p.ip })}>
              <span className="address">{p.ip}</span>
              <span className="peer-track">
                <i style={{ width: (p.total / most) * 100 + '%' }} />
              </span>
              <span>
                {count(p.total)} {p.total === 1 ? 'record' : 'records'}
              </span>
            </button>
          ))}
        </div>
      )}
    </Panel>
  )
}
export function WorldMap({ large = false }: { large?: boolean }) {
  const { overview: o, system } = useApp()
  if (!large && !system.geo) return <TopPeers />
  const locs = new Set(o.locations.map((d) => d.country)).size
  return (
    <Panel
      className={'map-panel' + (large ? ' large' : '')}
      title="Global connections"
      aside={
        large ? (
          <span className="muted small">{system.home?.city || 'No origin configured'}</span>
        ) : (
          <IconButton label="Expand network map" className="map-expand" onClick={() => go('map')}>
            <Maximize2 size={16} />
          </IconButton>
        )
      }
    >
      <MapCanvas large={large} />
      <div className="map-meta">
        <span className="map-label">
          <i />
          {system.demo ? 'Allowed' : 'Observed'}
        </span>
        {o.locations.some((d) => d.blocked <= d.total * 0.25 && d.alerts > d.total * 0.4) && (
          <span className="map-label flagged">
            <i />
            Flagged
          </span>
        )}
        <span className="map-label blocked">
          <i />
          Blocked
        </span>
        <span className="map-total">
          <Globe2 size={14} />
          {locs} {locs === 1 ? 'country' : 'countries'}
        </span>
      </div>
    </Panel>
  )
}

export function MapPage() {
  const { overview: o, system: s, device } = useApp()
  return (
    <div className="vertical">
      <WorldMap large />
      <Panel
        title="Remote locations"
        aside={
          <button className="inline-action" onClick={device}>
            Map setup <ArrowRight size={14} />
          </button>
        }
      >
        {!s.geo ? (
          <Empty icon={<Globe2 />} title="Location lookup is off">
            Use a local GeoIP City database to map remote addresses. No IP addresses are sent to a lookup
            service.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="locations">
              <thead>
                <tr>
                  <th>Country</th>
                  <th>City</th>
                  <th>Traffic</th>
                  <th>Records</th>
                  <th>Blocked</th>
                  <th>Threats</th>
                  <th>Last seen</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {o.locations.map((d, i) => (
                  <tr
                    key={i}
                    tabIndex={0}
                    onClick={() => go('traffic', { country: d.country })}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') go('traffic', { country: d.country })
                    }}
                  >
                    <td>
                      <span className="inline">
                        <Flag code={d.country} />
                        {country(d.country)}
                      </span>
                    </td>
                    <td>{d.city || '—'}</td>
                    <td>{bytes(d.bytes)}</td>
                    <td>{count(d.total)}</td>
                    <td>{count(d.blocked)}</td>
                    <td>{count(d.alerts)}</td>
                    <td>{time(d.last)}</td>
                    <td>
                      <ChevronRight size={15} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="panel-foot">
          Approximate locations by IP. Arcs show links to the device, not routing paths. {count(o.unmapped)}{' '}
          records outside the map.
        </div>
      </Panel>
    </div>
  )
}

export function InfoCard({
  title,
  number,
  icon,
  detail,
  color = 'teal',
}: {
  title: string
  number: ReactNode
  icon: ReactNode
  detail: ReactNode
  color?: string
}) {
  return (
    <div
      className={'panel info-card ' + color}
      style={{ '--metric': 'var(--' + color + ')' } as CSSProperties}
    >
      <div className="metric-head">
        <span className="metric-symbol">{icon}</span>
        {title}
      </div>
      <div className="metric-number">{number}</div>
      <div className="metric-bottom">{detail}</div>
    </div>
  )
}
