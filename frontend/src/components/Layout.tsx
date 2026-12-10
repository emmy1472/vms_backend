import { ReactNode, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { logout, User } from "../lib/api";
import Icon from "./Icon";
import { Avatar } from "./ui";
import ChangePassword from "./ChangePassword";

const NAV: Record<User["role"], { group?: string; to: string; label: string; icon: string }[]> = {
  admin: [
    { to: "/admin", label: "Overview", icon: "home" },
    { group: "People", to: "/admin/staff", label: "Staff accounts", icon: "users" },
    { to: "/admin/guests", label: "Guests", icon: "guest" },
    { group: "Gate", to: "/admin/logs", label: "Access logs", icon: "log" },
    { to: "/admin/devices", label: "Devices", icon: "laptop" },
    { group: "Comms", to: "/admin/announcements", label: "Announcements", icon: "megaphone" },
  ],
  employee: [
    { to: "/me", label: "My dashboard", icon: "home" },
    { group: "Guests", to: "/me/invite", label: "Invite a guest", icon: "invite" },
    { to: "/me/guests", label: "My guests", icon: "guest" },
    { group: "Me", to: "/me/devices", label: "My devices", icon: "laptop" },
    { to: "/me/attendance", label: "Attendance", icon: "clock" },
    { to: "/me/announcements", label: "Announcements", icon: "megaphone" },
  ],
  security: [
    { to: "/gate", label: "Gate scanner", icon: "scan" },
    { to: "/gate/today", label: "Today at the gate", icon: "calendar" },
    { group: "Records", to: "/gate/logs", label: "Access logs", icon: "log" },
    { to: "/gate/devices", label: "Devices", icon: "laptop" },
    { to: "/gate/announcements", label: "Announcements", icon: "megaphone" },
  ],
};
const ROLE_LABEL = { admin: "Administrator", employee: "Employee", security: "Security officer" };

export default function Layout({ user }: { user: User }) {
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const home = NAV[user.role][0].to;
  return (
    <div className="shell">
      <aside className={`side ${open ? "open" : ""}`} onClick={(e) => (e.target as HTMLElement).closest("a") && setOpen(false)}>
        <div className="brand"><img src="/logo.png" alt="" /><div><b>NETCO VMS</b><span>Visitor Management</span></div></div>
        {NAV[user.role].map((n) => (
          <Frag key={n.to}>
            {n.group && <div className="group">{n.group}</div>}
            <NavLink to={n.to} end={n.to === home} className={({ isActive }) => `nav ${isActive ? "active" : ""}`}>
              <Icon name={n.icon} />{n.label}
            </NavLink>
          </Frag>
        ))}
        <div className="me">
          <Avatar name={user.display_name} />
          <div><b>{user.display_name}</b><span>{ROLE_LABEL[user.role]}</span></div>
          <button className="btn ghost sm" onClick={logout} title="Sign out" aria-label="Sign out"><Icon name="logout" size={17} /></button>
        </div>
      </aside>
      <div className="main">
        <div className="topbar">
          <button className="btn ghost sm" onClick={() => setOpen(true)} aria-label="Open menu"><Icon name="menu" size={20} /></button>
          <img src="/logo.png" alt="" /><b>NETCO VMS</b>
        </div>
        {open && <div className="overlay" style={{ zIndex: 45 }} onClick={() => setOpen(false)} />}
        {user.is_demo && (
          <div className="demo-banner"><Icon name="alert" size={16} />You're using a shared demo account. Data resets every night, so feel free to try anything.</div>
        )}
        <div className="page" key={loc.pathname}><Outlet /></div>
      </div>
      {user.must_change_password && !user.is_demo && <ChangePassword forced />}
    </div>
  );
}

function Frag({ children }: { children: ReactNode }) { return <>{children}</>; }
