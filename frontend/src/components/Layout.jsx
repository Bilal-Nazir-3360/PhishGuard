import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';

function NavItem({ to, children }) {
  return (
    <NavLink
      to={to}
      className={({ isActive }) =>
        `px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
          isActive
            ? 'bg-brand-600 text-white shadow-sm'
            : 'text-slate-600 hover:bg-slate-100'
        }`
      }
      end
    >
      {children}
    </NavLink>
  );
}

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-30 backdrop-blur bg-white/80 border-b border-slate-200">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2">
            <div className="w-9 h-9 rounded-xl bg-brand-600 text-white grid place-items-center shadow-sm">
              <svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="M9 12l2 2 4-4" />
              </svg>
            </div>
            <div>
              <div className="font-bold text-slate-800 leading-tight">PhishGuard</div>
              <div className="text-[11px] text-slate-500 -mt-0.5">AI Phishing Detection</div>
            </div>
          </Link>

          <nav className="hidden sm:flex items-center gap-1">
            <NavItem to="/">Dashboard</NavItem>
            <NavItem to="/url">URL Scanner</NavItem>
            <NavItem to="/email">Email Scanner</NavItem>
            {user && <NavItem to="/history">History</NavItem>}
          </nav>

          <div className="flex items-center gap-2">
            {user ? (
              <>
                <div className="hidden sm:block text-sm text-slate-600">
                  <span className="text-slate-400">Hi,</span>{' '}
                  <span className="font-semibold">{user.name || user.email}</span>
                </div>
                <button
                  onClick={() => { logout(); navigate('/'); }}
                  className="btn-ghost"
                >
                  Logout
                </button>
              </>
            ) : (
              <>
                <Link to="/login" className="btn-ghost">Login</Link>
                <Link to="/register" className="btn-primary">Sign up</Link>
              </>
            )}
          </div>
        </div>
        <nav className="sm:hidden flex items-center gap-1 px-4 pb-3 overflow-x-auto">
          <NavItem to="/">Dashboard</NavItem>
          <NavItem to="/url">URL</NavItem>
          <NavItem to="/email">Email</NavItem>
          {user && <NavItem to="/history">History</NavItem>}
        </nav>
      </header>

      <main className="flex-1">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8">
          <Outlet />
        </div>
      </main>

      <footer className="border-t border-slate-200 bg-white/60">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-6 text-center text-sm text-slate-500">
          PhishGuard · AI-Powered Phishing URL & Email Detection · 7th Semester Information Security Project
        </div>
      </footer>
    </div>
  );
}
