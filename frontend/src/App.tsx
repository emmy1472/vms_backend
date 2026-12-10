import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router";
import Layout from "./components/Layout";
import { Loading } from "./components/ui";
import { useSession } from "./lib/hooks";
import Login from "./pages/Login";
import ForgotPassword from "./pages/ForgotPassword";
import GuestPass from "./pages/GuestPass";
import Announcements from "./pages/Announcements";
import AdminOverview from "./pages/admin/Overview";
import Staff from "./pages/admin/Staff";
import GuestsAll from "./pages/admin/Guests";
import Logs from "./pages/Logs";
import Devices from "./pages/Devices";
import EmployeeHome from "./pages/employee/Home";
import Invite from "./pages/employee/Invite";
import MyGuests from "./pages/employee/MyGuests";
import Attendance from "./pages/employee/Attendance";
import Today from "./pages/security/Today";

const Gate = lazy(() => import("./pages/security/Gate"));
const HOME = { admin: "/admin", employee: "/me", security: "/gate" } as const;

export default function App() {
  const s = useSession();
  const user = s?.user;
  return (
    <Routes>
      <Route path="/pass/:token" element={<GuestPass />} />
      <Route path="/login" element={user ? <Navigate to={HOME[user.role]} replace /> : <Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      {!user ? <Route path="*" element={<Navigate to="/login" replace />} /> : (
        <Route element={<Layout user={user} />}>
          {user.role === "admin" && <>
            <Route path="/admin" element={<AdminOverview />} />
            <Route path="/admin/staff" element={<Staff />} />
            <Route path="/admin/guests" element={<GuestsAll />} />
            <Route path="/admin/logs" element={<Logs />} />
            <Route path="/admin/devices" element={<Devices role="admin" />} />
            <Route path="/admin/announcements" element={<Announcements canPost />} />
          </>}
          {user.role === "employee" && <>
            <Route path="/me" element={<EmployeeHome />} />
            <Route path="/me/invite" element={<Invite />} />
            <Route path="/me/guests" element={<MyGuests />} />
            <Route path="/me/devices" element={<Devices role="employee" />} />
            <Route path="/me/attendance" element={<Attendance />} />
            <Route path="/me/announcements" element={<Announcements />} />
          </>}
          {user.role === "security" && <>
            <Route path="/gate" element={<Suspense fallback={<Loading />}><Gate /></Suspense>} />
            <Route path="/gate/today" element={<Today />} />
            <Route path="/gate/logs" element={<Logs />} />
            <Route path="/gate/devices" element={<Devices role="security" />} />
            <Route path="/gate/announcements" element={<Announcements />} />
          </>}
          <Route path="*" element={<Navigate to={HOME[user.role]} replace />} />
        </Route>
      )}
    </Routes>
  );
}
