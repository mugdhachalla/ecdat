import { NavLink } from "react-router-dom";
import { NAV_SECTIONS } from "./navigation";

function ShieldMark() {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2 4 5v6c0 5.25 3.4 9.74 8 11 4.6-1.26 8-5.75 8-11V5l-8-3Z"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path d="m9 12 2 2 4-4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Sidebar() {
  return (
    <nav
      aria-label="Primary"
      className="flex h-full w-64 shrink-0 flex-col border-r border-border bg-base-900"
    >
      <div className="flex items-center gap-2 px-5 py-5">
        <span className="text-accent">
          <ShieldMark />
        </span>
        <div className="leading-none">
          <div className="text-sm font-bold tracking-wide text-ink-primary">ECDAT</div>
          <div className="text-[10px] uppercase tracking-widest text-ink-muted">Crypto Intelligence</div>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto scrollbar-thin px-3 py-2">
        {NAV_SECTIONS.map((section) => (
          <div key={section.title} className="mb-5">
            <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-widest text-ink-faint">
              {section.title}
            </div>
            <ul className="space-y-0.5">
              {section.items.map((item) => (
                <li key={item.label}>
                  <NavLink
                    to={item.to}
                    className={({ isActive }) =>
                      `flex items-center justify-between rounded-md px-2.5 py-1.5 text-sm transition-colors ${
                        isActive
                          ? "bg-accent-soft text-ink-primary"
                          : "text-ink-secondary hover:bg-surface-overlay hover:text-ink-primary"
                      }`
                    }
                  >
                    <span>{item.label}</span>
                    {item.status === "placeholder" && (
                      <span className="rounded bg-surface-overlay px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wider text-ink-faint">
                        Soon
                      </span>
                    )}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div className="border-t border-border-subtle px-4 py-3 text-[11px] text-ink-faint">
        ECDAT MVP · SIH 2026 PS 164
      </div>
    </nav>
  );
}
