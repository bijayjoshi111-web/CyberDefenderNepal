import { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Shield, User, Lock, AlertCircle, Loader2, Eye, EyeOff, Fingerprint } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';

// Animated particles component
function CyberParticles() {
  return (
    <div className="absolute inset-0 overflow-hidden pointer-events-none">
      {/* Animated grid */}
      <div className="absolute inset-0 opacity-20">
        <div
          className="absolute inset-0"
          style={{
            backgroundImage: `
              linear-gradient(rgba(59, 130, 246, 0.1) 1px, transparent 1px),
              linear-gradient(90deg, rgba(59, 130, 246, 0.1) 1px, transparent 1px)
            `,
            backgroundSize: '50px 50px',
            animation: 'grid-flow 20s linear infinite'
          }}
        />
      </div>

      {/* Floating orbs */}
      <div className="absolute top-1/4 left-1/4 w-96 h-96 bg-blue-500/10 rounded-full blur-3xl animate-float" />
      <div className="absolute bottom-1/4 right-1/4 w-80 h-80 bg-purple-500/10 rounded-full blur-3xl animate-float-delayed" />
      <div className="absolute top-1/2 left-1/2 w-64 h-64 bg-cyan-500/10 rounded-full blur-3xl animate-float" style={{ animationDelay: '1s' }} />

      {/* Scan lines */}
      <div className="absolute inset-0 opacity-5">
        {[...Array(20)].map((_, i) => (
          <div
            key={i}
            className="absolute w-full h-px bg-gradient-to-r from-transparent via-blue-400 to-transparent"
            style={{
              top: `${i * 5}%`,
              animation: `scan-line ${3 + i * 0.2}s linear infinite`,
              animationDelay: `${i * 0.1}s`
            }}
          />
        ))}
      </div>

      {/* Corner decorations */}
      <div className="absolute top-8 left-8 w-24 h-24">
        <div className="absolute top-0 left-0 w-12 h-px bg-gradient-to-r from-blue-500 to-transparent" />
        <div className="absolute top-0 left-0 w-px h-12 bg-gradient-to-b from-blue-500 to-transparent" />
      </div>
      <div className="absolute top-8 right-8 w-24 h-24">
        <div className="absolute top-0 right-0 w-12 h-px bg-gradient-to-l from-blue-500 to-transparent" />
        <div className="absolute top-0 right-0 w-px h-12 bg-gradient-to-b from-blue-500 to-transparent" />
      </div>
      <div className="absolute bottom-8 left-8 w-24 h-24">
        <div className="absolute bottom-0 left-0 w-12 h-px bg-gradient-to-r from-blue-500 to-transparent" />
        <div className="absolute bottom-0 left-0 w-px h-12 bg-gradient-to-t from-blue-500 to-transparent" />
      </div>
      <div className="absolute bottom-8 right-8 w-24 h-24">
        <div className="absolute bottom-0 right-0 w-12 h-px bg-gradient-to-l from-blue-500 to-transparent" />
        <div className="absolute bottom-0 right-0 w-px h-12 bg-gradient-to-t from-blue-500 to-transparent" />
      </div>
    </div>
  );
}

// Hexagon background pattern
function HexPattern() {
  return (
    <div className="absolute inset-0 opacity-5 hex-pattern" />
  );
}

export default function Login() {
  const navigate = useNavigate();
  const { login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [focusedField, setFocusedField] = useState<string | null>(null);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setIsLoading(true);

    try {
      await login(username, password);
      navigate('/dashboard');
    } catch (err: any) {
      const message = err.response?.data?.detail || 'Invalid username or password';
      setError(message);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 flex items-center justify-center px-4 relative overflow-hidden">
      {/* Background effects */}
      <CyberParticles />
      <HexPattern />

      {/* Radial gradient overlay */}
      <div className="absolute inset-0 bg-gradient-radial from-blue-500/5 via-transparent to-transparent" />

      <div className={`max-w-md w-full relative z-10 transition-all duration-1000 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-8'}`}>
        {/* Logo and Title */}
        <div className="text-center mb-8">
          <div className="flex justify-center mb-6">
            <div className="relative group">
              {/* Glow effect */}
              <div className="absolute -inset-4 bg-blue-500/20 rounded-3xl blur-xl group-hover:bg-blue-500/30 transition-all duration-500 animate-pulse-glow" />

              {/* Shield icon container */}
              <div className="relative bg-gradient-to-br from-blue-600 via-blue-500 to-indigo-600 p-5 rounded-2xl shadow-lg shadow-blue-500/30 transform group-hover:scale-105 transition-transform duration-300">
                <Shield className="w-14 h-14 text-white drop-shadow-lg" />

                {/* Animated ring */}
                <div className="absolute inset-0 rounded-2xl border-2 border-blue-400/50 animate-pulse-ring" />
              </div>
            </div>
          </div>

          <h1 className="text-4xl font-bold mb-2">
            <span className="bg-gradient-to-r from-white via-blue-100 to-white bg-clip-text text-transparent">
              CyberDefender
            </span>
          </h1>
          <h2 className="text-xl font-semibold text-blue-400 mb-2">Nepal</h2>
          <p className="text-slate-400 flex items-center justify-center gap-2">
            <Fingerprint className="w-4 h-4" />
            Secure Access Portal
          </p>
        </div>

        {/* Login Form Card */}
        <div className="relative">
          {/* Card glow effect */}
          <div className="absolute -inset-1 bg-gradient-to-r from-blue-500/20 via-purple-500/20 to-blue-500/20 rounded-2xl blur-lg opacity-75" />

          <div className="relative bg-slate-900/90 backdrop-blur-xl rounded-2xl shadow-2xl p-8 border border-slate-700/50">
            {/* Decorative top line */}
            <div className="absolute top-0 left-1/2 -translate-x-1/2 w-1/2 h-px bg-gradient-to-r from-transparent via-blue-500 to-transparent" />

            <h3 className="text-xl font-semibold text-white mb-6 flex items-center gap-3">
              <div className="w-1 h-6 bg-gradient-to-b from-blue-500 to-purple-500 rounded-full" />
              Sign in to your account
            </h3>

            {error && (
              <div className="mb-6 p-4 bg-red-500/10 border border-red-500/30 rounded-xl flex items-center gap-3 animate-fade-in">
                <div className="p-2 bg-red-500/20 rounded-lg">
                  <AlertCircle className="w-5 h-5 text-red-400" />
                </div>
                <span className="text-red-300 text-sm">{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-6">
              <div className="space-y-2">
                <label htmlFor="username" className="block text-sm font-medium text-slate-300">
                  Username
                </label>
                <div className="relative group">
                  {/* Focus glow effect */}
                  <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focusedField === 'username' ? 'opacity-100' : 'opacity-0'}`} />

                  <div className="relative">
                    <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focusedField === 'username' ? 'text-blue-400' : 'text-slate-500'}`}>
                      <User className="w-5 h-5" />
                    </div>
                    <input
                      id="username"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      onFocus={() => setFocusedField('username')}
                      onBlur={() => setFocusedField(null)}
                      required
                      className="w-full pl-12 pr-4 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300"
                      placeholder="Enter your username"
                    />
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <label htmlFor="password" className="block text-sm font-medium text-slate-300">
                  Password
                </label>
                <div className="relative group">
                  {/* Focus glow effect */}
                  <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focusedField === 'password' ? 'opacity-100' : 'opacity-0'}`} />

                  <div className="relative">
                    <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focusedField === 'password' ? 'text-blue-400' : 'text-slate-500'}`}>
                      <Lock className="w-5 h-5" />
                    </div>
                    <input
                      id="password"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onFocus={() => setFocusedField('password')}
                      onBlur={() => setFocusedField(null)}
                      required
                      className="w-full pl-12 pr-12 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300"
                      placeholder="Enter your password"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute inset-y-0 right-0 pr-4 flex items-center text-slate-500 hover:text-blue-400 transition-colors duration-200"
                    >
                      {showPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                    </button>
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={isLoading}
                className="relative w-full py-4 px-6 overflow-hidden group"
              >
                {/* Button background gradient */}
                <div className="absolute inset-0 bg-gradient-to-r from-blue-600 via-blue-500 to-indigo-600 rounded-xl transition-all duration-300 group-hover:from-blue-500 group-hover:via-blue-400 group-hover:to-indigo-500" />

                {/* Button glow */}
                <div className="absolute inset-0 rounded-xl opacity-0 group-hover:opacity-100 transition-opacity duration-300 shadow-lg shadow-blue-500/50" />

                {/* Shine effect */}
                <div className="absolute inset-0 -translate-x-full group-hover:translate-x-full transition-transform duration-700 bg-gradient-to-r from-transparent via-white/20 to-transparent" />

                {/* Button content */}
                <span className="relative flex items-center justify-center gap-2 text-white font-semibold text-lg">
                  {isLoading ? (
                    <>
                      <Loader2 className="w-5 h-5 animate-spin" />
                      Authenticating...
                    </>
                  ) : (
                    <>
                      <Lock className="w-5 h-5" />
                      Sign In
                    </>
                  )}
                </span>
              </button>
            </form>

            <div className="mt-8 text-center">
              <p className="text-slate-400 text-sm">
                Don't have an account?{' '}
                <Link
                  to="/register"
                  className="text-blue-400 hover:text-blue-300 font-medium transition-colors duration-200 hover:underline underline-offset-4"
                >
                  Request Access
                </Link>
              </p>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="mt-10 text-center space-y-2">
          <div className="flex items-center justify-center gap-2 text-slate-400 text-sm">
            <div className="w-2 h-2 bg-green-500 rounded-full animate-pulse" />
            <span>System Online</span>
          </div>
          <p className="text-slate-500 text-sm font-medium">
            Government of Nepal - Cybersecurity Division
          </p>
          <p className="text-slate-600 text-xs flex items-center justify-center gap-2">
            <Shield className="w-3 h-3" />
            Authorized personnel only. All access is monitored and logged.
          </p>
        </div>
      </div>

      {/* Additional CSS for custom animations */}
      <style>{`
        @keyframes grid-flow {
          0% { transform: translateY(0); }
          100% { transform: translateY(50px); }
        }

        @keyframes scan-line {
          0% { transform: translateX(-100%); opacity: 0; }
          50% { opacity: 1; }
          100% { transform: translateX(100%); opacity: 0; }
        }
      `}</style>
    </div>
  );
}
