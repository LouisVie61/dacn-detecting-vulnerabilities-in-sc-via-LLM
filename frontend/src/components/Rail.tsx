import { useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { Icon, type IconName } from "./Icon";

function currentTheme(): "dark" | "light" {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}

function RailLink({ to, icon, label, active }: { to: string; icon: IconName; label: string; active: boolean }) {
  return (
    <NavLink
      to={to}
      title={label}
      aria-label={label}
      aria-current={active ? "page" : undefined}
      className={
        "grid h-10 w-10 place-items-center rounded-lg transition-colors " +
        (active ? "bg-accent-soft text-accent" : "text-ink2 hover:bg-surface2 hover:text-ink")
      }
    >
      <Icon name={icon} className="h-5 w-5" />
    </NavLink>
  );
}

/** Icon column on the left replacing the header bar (mockup v4). */
export function Rail() {
  const { pathname } = useLocation();
  const [theme, setTheme] = useState(currentTheme);
  const toggle = () => {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    // Browser chrome on mobile follows the page background of the theme.
    const background = getComputedStyle(document.documentElement).getPropertyValue("--bg").trim();
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", background);
    try {
      localStorage.setItem("vs-theme", next);
    } catch {
      /* ignore if it cannot be saved */
    }
    setTheme(next);
  };
  const onHistory = pathname.startsWith("/history");
  return (
    <nav
      aria-label="Navigation"
      className="sticky top-0 flex h-screen w-14 shrink-0 flex-col items-center gap-1 border-r border-line bg-surface py-3"
    >
      <span className="mb-3 grid h-9 w-9 place-items-center rounded-lg bg-accent text-accent-ink" title="VulnScan">
        <Icon name="shield" className="h-5 w-5" />
      </span>
      <RailLink to="/" icon="scan" label="Scan" active={!onHistory} />
      <RailLink to="/history" icon="history" label="Scan history" active={onHistory} />
      <button
        type="button"
        onClick={toggle}
        title={theme === "dark" ? "Light theme" : "Dark theme"}
        aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        className="mt-auto grid h-10 w-10 place-items-center rounded-lg text-ink2 transition-colors hover:bg-surface2 hover:text-ink"
      >
        <Icon name={theme === "dark" ? "sun" : "moon"} className="h-5 w-5" />
      </button>
    </nav>
  );
}
