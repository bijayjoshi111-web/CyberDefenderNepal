import { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Network,
  Monitor,
  Mail,
  Shield,
  Bug,
  Brain,
  FileText,
  Settings,
  Bell,
  User,
  Search,
  LogOut,
  ChevronDown,
  Sun,
  Moon,
  Zap,
  Activity,
  Menu,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useTheme } from '../contexts/ThemeContext';

const navItems = [
  { path: '/dashboard', icon: LayoutDashboard, label: 'Dashboard', color: 'blue' },
  { path: '/network', icon: Network, label: 'Network Monitor', color: 'cyan' },
  { path: '/endpoints', icon: Monitor, label: 'Endpoint Security', color: 'green' },
  { path: '/email', icon: Mail, label: 'Email Security', color: 'purple' },
  { path: '/threat-intel', icon: Shield, label: 'Threat Intelligence', color: 'red' },
  { path: '/vulnerabilities', icon: Bug, label: 'Vulnerabilities', color: 'orange' },
  { path: '/ai-detection', icon: Brain, label: 'AI Detection', color: 'pink' },
  { path: '/auto-response', icon: Zap, label: 'Auto Response', color: 'yellow' },
  { path: '/reports', icon: FileText, label: 'Reports', color: 'indigo' },
  { path: '/settings', icon: Settings, label: 'Settings', color: 'slate' },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const { toggleTheme, isDark } = useTheme();
  const location = useLocation();
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
  const [searchFocused, setSearchFocused] = useState(false);
  const [currentTime, setCurrentTime] = useState(new Date());

  useEffect(() => {
    const timer = setInterval(() => setCurrentTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Close mobile menu on route change
  useEffect(() => {
    setIsMobileMenuOpen(false);
  }, [location]);

  const handleLogout = () => {
    logout();
  };

  const getRoleBadgeColor = (role: string) => {
    switch (role) {
      case 'super_admin':
        return 'from-purple-500 to-pink-500';
      case 'admin':
        return 'from-red-500 to-orange-500';
      case 'analyst':
        return 'from-blue-500 to-cyan-500';
      default:
        return 'from-gray-500 to-slate-500';
    }
  };

  return (
    <div className="flex min-h-screen bg-slate-900">
      {/* Mobile menu overlay */}
      {isMobileMenuOpen && (
        <div
          className="fixed inset-0 bg-black/50 backdrop-blur-sm z-40 lg:hidden"
          onClick={() => setIsMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside className={`sidebar ${isMobileMenuOpen ? 'open' : ''}`}>
        {/* Logo Section */}
        <div className="p-6 border-b border-slate-800/50">
          <div className="flex items-center gap-3">
            <div className="relative group">
              {/* Logo glow effect */}
              <div className="absolute -inset-1 bg-gradient-to-r from-blue-600 to-purple-600 rounded-xl blur opacity-30 group-hover:opacity-50 transition-opacity duration-300" />
              <div className="relative w-11 h-11 bg-gradient-to-br from-blue-600 to-indigo-600 rounded-xl flex items-center justify-center shadow-lg">
                <Shield className="w-6 h-6 text-white" />
              </div>
            </div>
            <div>
              <h1 className="font-bold text-lg text-white tracking-tight">CyberDefender</h1>
              <p className="text-xs text-blue-400 font-medium">Nepal SOC</p>
            </div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="py-4 px-2 flex-1 overflow-y-auto">
          <div className="space-y-1">
            {navItems.map((item, index) => (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  `sidebar-item group ${isActive ? 'active' : ''}`
                }
                style={{ animationDelay: `${index * 50}ms` }}
              >
                <div className={`p-2 rounded-lg transition-all duration-300 ${
                  location.pathname === item.path
                    ? 'bg-blue-500/20 text-blue-400'
                    : 'text-slate-400 group-hover:text-white group-hover:bg-slate-800/50'
                }`}>
                  <item.icon className="w-5 h-5" />
                </div>
                <span className="flex-1">{item.label}</span>
                {location.pathname === item.path && (
                  <div className="w-1.5 h-1.5 rounded-full bg-blue-400 animate-pulse" />
                )}
              </NavLink>
            ))}
          </div>
        </nav>

        {/* System Status Card */}
        <div className="p-4">
          <div className="relative overflow-hidden bg-gradient-to-br from-slate-800/80 to-slate-900/80 rounded-xl p-4 border border-slate-700/50">
            {/* Decorative gradient */}
            <div className="absolute top-0 right-0 w-20 h-20 bg-gradient-to-br from-green-500/10 to-transparent rounded-bl-3xl" />

            <div className="flex items-center gap-3 mb-3">
              <div className="relative">
                <div className="w-3 h-3 bg-green-500 rounded-full animate-pulse" />
                <div className="absolute inset-0 w-3 h-3 bg-green-500 rounded-full animate-ping opacity-50" />
              </div>
              <span className="text-sm font-medium text-slate-200">System Online</span>
            </div>

            <div className="flex items-center justify-between text-xs text-slate-400">
              <div className="flex items-center gap-1">
                <Activity className="w-3 h-3" />
                <span>Active</span>
              </div>
              <span>{currentTime.toLocaleTimeString()}</span>
            </div>

            {/* Progress bar */}
            <div className="mt-3">
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-400">System Health</span>
                <span className="text-green-400">98%</span>
              </div>
              <div className="h-1.5 bg-slate-700 rounded-full overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-green-500 to-emerald-400 rounded-full transition-all duration-1000"
                  style={{ width: '98%' }}
                />
              </div>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-content">
        {/* Header */}
        <header className="flex items-center justify-between mb-8 relative">
          {/* Mobile menu toggle */}
          <button
            onClick={() => setIsMobileMenuOpen(!isMobileMenuOpen)}
            className="lg:hidden p-2 text-slate-400 hover:text-white transition-colors"
          >
            {isMobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
          </button>

          {/* Search bar */}
          <div className="flex items-center gap-4 flex-1">
            <div className={`relative transition-all duration-300 ${searchFocused ? 'w-96' : 'w-80'}`}>
              {/* Search glow effect */}
              <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/30 to-purple-500/30 rounded-xl blur transition-opacity duration-300 ${searchFocused ? 'opacity-100' : 'opacity-0'}`} />

              <div className="relative">
                <Search className={`absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 transition-colors duration-300 ${searchFocused ? 'text-blue-400' : 'text-slate-400'}`} />
                <input
                  type="text"
                  placeholder="Search threats, IPs, alerts..."
                  onFocus={() => setSearchFocused(true)}
                  onBlur={() => setSearchFocused(false)}
                  className="w-full pl-12 pr-4 py-3 bg-slate-800/50 backdrop-blur-sm border border-slate-700/50 rounded-xl text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800 transition-all duration-300"
                />
                <kbd className="absolute right-4 top-1/2 -translate-y-1/2 hidden sm:inline-flex items-center gap-1 px-2 py-1 text-xs text-slate-500 bg-slate-700/50 rounded-md border border-slate-600/50">
                  <span className="text-[10px]">ctrl</span>K
                </kbd>
              </div>
            </div>
          </div>

          {/* Right side actions */}
          <div className="flex items-center gap-3">
            {/* Theme Toggle */}
            <button
              onClick={toggleTheme}
              className="theme-toggle group"
              title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              <div className="relative w-5 h-5">
                <Sun className={`absolute inset-0 w-5 h-5 transition-all duration-300 ${isDark ? 'opacity-100 rotate-0' : 'opacity-0 rotate-90'}`} />
                <Moon className={`absolute inset-0 w-5 h-5 transition-all duration-300 ${isDark ? 'opacity-0 -rotate-90' : 'opacity-100 rotate-0'}`} />
              </div>
            </button>

            {/* Notifications */}
            <button className="relative p-2.5 rounded-xl bg-slate-800/50 text-slate-400 hover:text-white hover:bg-slate-700/50 transition-all duration-300 border border-slate-700/50">
              <Bell className="w-5 h-5" />
              <span className="notification-dot" />
            </button>

            {/* User Menu */}
            <div className="relative pl-3 border-l border-slate-700/50">
              <button
                onClick={() => setShowUserMenu(!showUserMenu)}
                className="flex items-center gap-3 hover:bg-slate-800/50 rounded-xl p-2 transition-all duration-300 group"
              >
                <div className="text-right hidden sm:block">
                  <p className="text-sm font-medium text-slate-100">
                    {user?.full_name || user?.username || 'User'}
                  </p>
                  <div className="flex items-center justify-end gap-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full text-white bg-gradient-to-r ${getRoleBadgeColor(user?.role || 'viewer')}`}>
                      {user?.role || 'viewer'}
                    </span>
                  </div>
                </div>

                <div className="relative">
                  <div className="w-10 h-10 bg-gradient-to-br from-blue-600 to-purple-600 rounded-xl flex items-center justify-center shadow-lg group-hover:shadow-blue-500/20 transition-shadow duration-300">
                    <User className="w-5 h-5 text-white" />
                  </div>
                  <div className="absolute -bottom-0.5 -right-0.5 w-3 h-3 bg-green-500 rounded-full border-2 border-slate-900" />
                </div>

                <ChevronDown className={`w-4 h-4 text-slate-400 transition-transform duration-300 ${showUserMenu ? 'rotate-180' : ''}`} />
              </button>

              {/* Dropdown Menu */}
              {showUserMenu && (
                <>
                  <div
                    className="fixed inset-0 z-40"
                    onClick={() => setShowUserMenu(false)}
                  />
                  <div className="absolute right-0 mt-2 w-64 bg-slate-800/95 backdrop-blur-xl border border-slate-700/50 rounded-xl shadow-2xl z-50 overflow-hidden animate-fade-in-down">
                    {/* User info header */}
                    <div className="p-4 border-b border-slate-700/50 bg-gradient-to-r from-slate-800 to-slate-800/50">
                      <div className="flex items-center gap-3">
                        <div className="w-12 h-12 bg-gradient-to-br from-blue-600 to-purple-600 rounded-xl flex items-center justify-center">
                          <User className="w-6 h-6 text-white" />
                        </div>
                        <div>
                          <p className="text-sm font-semibold text-white">{user?.full_name || user?.username}</p>
                          <p className="text-xs text-slate-400">{user?.email}</p>
                        </div>
                      </div>
                      {user?.department && (
                        <p className="text-xs text-slate-500 mt-2 pl-15">{user.department}</p>
                      )}
                    </div>

                    {/* Menu items */}
                    <div className="py-2">
                      <NavLink
                        to="/settings"
                        onClick={() => setShowUserMenu(false)}
                        className="flex items-center gap-3 px-4 py-3 text-sm text-slate-300 hover:bg-slate-700/50 transition-colors group"
                      >
                        <div className="p-2 rounded-lg bg-slate-700/50 group-hover:bg-slate-600/50 transition-colors">
                          <Settings className="w-4 h-4" />
                        </div>
                        <span>Settings</span>
                      </NavLink>

                      <button
                        onClick={handleLogout}
                        className="w-full flex items-center gap-3 px-4 py-3 text-sm text-red-400 hover:bg-red-500/10 transition-colors group"
                      >
                        <div className="p-2 rounded-lg bg-red-500/10 group-hover:bg-red-500/20 transition-colors">
                          <LogOut className="w-4 h-4" />
                        </div>
                        <span>Sign Out</span>
                      </button>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="animate-fade-in">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
