import { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { Shield, User, Lock, Mail, Building, UserCircle, AlertCircle, Loader2, CheckCircle, Eye, EyeOff, Fingerprint, UserPlus } from 'lucide-react';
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

export default function Register() {
  const navigate = useNavigate();
  const { register } = useAuth();
  const [formData, setFormData] = useState({
    username: '',
    email: '',
    password: '',
    confirmPassword: '',
    full_name: '',
    department: '',
  });
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [focusedField, setFocusedField] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => {
    setFormData({
      ...formData,
      [e.target.name]: e.target.value,
    });
  };

  const validateForm = () => {
    if (formData.password !== formData.confirmPassword) {
      setError('Passwords do not match');
      return false;
    }
    if (formData.password.length < 8) {
      setError('Password must be at least 8 characters long');
      return false;
    }
    if (formData.username.length < 3) {
      setError('Username must be at least 3 characters long');
      return false;
    }
    return true;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');

    if (!validateForm()) return;

    setIsLoading(true);

    try {
      await register({
        username: formData.username,
        email: formData.email,
        password: formData.password,
        full_name: formData.full_name || undefined,
        department: formData.department || undefined,
      });
      setSuccess(true);
    } catch (err: any) {
      const message = err.response?.data?.detail || 'Registration failed. Please try again.';
      setError(message);
    } finally {
      setIsLoading(false);
    }
  };

  if (success) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 flex items-center justify-center px-4 relative overflow-hidden">
        <CyberParticles />
        <div className={`max-w-md w-full relative z-10 transition-all duration-700 ${mounted ? 'opacity-100 scale-100' : 'opacity-0 scale-95'}`}>
          <div className="relative">
            <div className="absolute -inset-1 bg-gradient-to-r from-green-500/20 via-emerald-500/20 to-green-500/20 rounded-2xl blur-lg opacity-75" />
            <div className="relative bg-slate-900/90 backdrop-blur-xl rounded-2xl shadow-2xl p-8 border border-slate-700/50 text-center">
              <div className="flex justify-center mb-6">
                <div className="relative">
                  <div className="absolute -inset-2 bg-green-500/20 rounded-full blur-lg animate-pulse" />
                  <div className="relative bg-gradient-to-br from-green-600 to-emerald-600 p-5 rounded-full shadow-lg shadow-green-500/30">
                    <CheckCircle className="w-12 h-12 text-white" />
                  </div>
                </div>
              </div>
              <h2 className="text-2xl font-bold text-white mb-4">Registration Successful!</h2>
              <p className="text-slate-400 mb-8">
                Your account has been created. You can now sign in with your credentials.
              </p>
              <button
                onClick={() => navigate('/login')}
                className="relative w-full py-4 px-6 overflow-hidden group"
              >
                <div className="absolute inset-0 bg-gradient-to-r from-green-600 via-green-500 to-emerald-600 rounded-xl transition-all duration-300 group-hover:from-green-500 group-hover:via-green-400 group-hover:to-emerald-500" />
                <div className="absolute inset-0 -translate-x-full group-hover:translate-x-full transition-transform duration-700 bg-gradient-to-r from-transparent via-white/20 to-transparent" />
                <span className="relative flex items-center justify-center gap-2 text-white font-semibold text-lg">
                  Go to Sign In
                </span>
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 flex items-center justify-center px-4 py-8 relative overflow-hidden">
      <CyberParticles />
      <div className="absolute inset-0 opacity-5 hex-pattern" />
      <div className="absolute inset-0 bg-gradient-radial from-blue-500/5 via-transparent to-transparent" />

      <div className={`max-w-md w-full relative z-10 transition-all duration-1000 ${mounted ? 'opacity-100 translate-y-0' : 'opacity-0 translate-y-8'}`}>
        {/* Logo and Title */}
        <div className="text-center mb-8">
          <div className="flex justify-center mb-6">
            <div className="relative group">
              <div className="absolute -inset-4 bg-blue-500/20 rounded-3xl blur-xl group-hover:bg-blue-500/30 transition-all duration-500 animate-pulse-glow" />
              <div className="relative bg-gradient-to-br from-blue-600 via-blue-500 to-indigo-600 p-5 rounded-2xl shadow-lg shadow-blue-500/30 transform group-hover:scale-105 transition-transform duration-300">
                <Shield className="w-14 h-14 text-white drop-shadow-lg" />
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
            Request System Access
          </p>
        </div>

        {/* Register Form Card */}
        <div className="relative">
          <div className="absolute -inset-1 bg-gradient-to-r from-blue-500/20 via-purple-500/20 to-blue-500/20 rounded-2xl blur-lg opacity-75" />
          <div className="relative bg-slate-900/90 backdrop-blur-xl rounded-2xl shadow-2xl p-8 border border-slate-700/50">
            <div className="absolute top-0 left-1/2 -translate-x-1/2 w-1/2 h-px bg-gradient-to-r from-transparent via-blue-500 to-transparent" />

            <h3 className="text-xl font-semibold text-white mb-6 flex items-center gap-3">
              <div className="w-1 h-6 bg-gradient-to-b from-blue-500 to-purple-500 rounded-full" />
              Create your account
            </h3>

            {error && (
              <div className="mb-6 p-4 bg-red-500/10 border border-red-500/30 rounded-xl flex items-center gap-3 animate-fade-in">
                <div className="p-2 bg-red-500/20 rounded-lg">
                  <AlertCircle className="w-5 h-5 text-red-400" />
                </div>
                <span className="text-red-300 text-sm">{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {/* Username */}
              <InputField
                id="username"
                name="username"
                type="text"
                label="Username"
                value={formData.username}
                onChange={handleChange}
                icon={User}
                placeholder="Choose a username"
                required
                focused={focusedField === 'username'}
                onFocus={() => setFocusedField('username')}
                onBlur={() => setFocusedField(null)}
              />

              {/* Email */}
              <InputField
                id="email"
                name="email"
                type="email"
                label="Email Address"
                value={formData.email}
                onChange={handleChange}
                icon={Mail}
                placeholder="your.email@gov.np"
                required
                focused={focusedField === 'email'}
                onFocus={() => setFocusedField('email')}
                onBlur={() => setFocusedField(null)}
              />

              {/* Full Name */}
              <InputField
                id="full_name"
                name="full_name"
                type="text"
                label="Full Name"
                value={formData.full_name}
                onChange={handleChange}
                icon={UserCircle}
                placeholder="Your full name"
                focused={focusedField === 'full_name'}
                onFocus={() => setFocusedField('full_name')}
                onBlur={() => setFocusedField(null)}
              />

              {/* Department */}
              <div className="space-y-2">
                <label htmlFor="department" className="block text-sm font-medium text-slate-300">
                  Department
                </label>
                <div className="relative group">
                  <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focusedField === 'department' ? 'opacity-100' : 'opacity-0'}`} />
                  <div className="relative">
                    <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focusedField === 'department' ? 'text-blue-400' : 'text-slate-500'}`}>
                      <Building className="w-5 h-5" />
                    </div>
                    <select
                      id="department"
                      name="department"
                      value={formData.department}
                      onChange={handleChange}
                      onFocus={() => setFocusedField('department')}
                      onBlur={() => setFocusedField(null)}
                      className="w-full pl-12 pr-4 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300 appearance-none cursor-pointer"
                    >
                      <option value="">Select department</option>
                      <option value="IT Security">IT Security</option>
                      <option value="Network Operations">Network Operations</option>
                      <option value="Incident Response">Incident Response</option>
                      <option value="Compliance">Compliance</option>
                      <option value="Administration">Administration</option>
                      <option value="Other">Other</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* Password */}
              <div className="space-y-2">
                <label htmlFor="password" className="block text-sm font-medium text-slate-300">
                  Password *
                </label>
                <div className="relative group">
                  <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focusedField === 'password' ? 'opacity-100' : 'opacity-0'}`} />
                  <div className="relative">
                    <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focusedField === 'password' ? 'text-blue-400' : 'text-slate-500'}`}>
                      <Lock className="w-5 h-5" />
                    </div>
                    <input
                      id="password"
                      name="password"
                      type={showPassword ? 'text' : 'password'}
                      value={formData.password}
                      onChange={handleChange}
                      onFocus={() => setFocusedField('password')}
                      onBlur={() => setFocusedField(null)}
                      required
                      minLength={8}
                      className="w-full pl-12 pr-12 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300"
                      placeholder="Minimum 8 characters"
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

              {/* Confirm Password */}
              <div className="space-y-2">
                <label htmlFor="confirmPassword" className="block text-sm font-medium text-slate-300">
                  Confirm Password *
                </label>
                <div className="relative group">
                  <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focusedField === 'confirmPassword' ? 'opacity-100' : 'opacity-0'}`} />
                  <div className="relative">
                    <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focusedField === 'confirmPassword' ? 'text-blue-400' : 'text-slate-500'}`}>
                      <Lock className="w-5 h-5" />
                    </div>
                    <input
                      id="confirmPassword"
                      name="confirmPassword"
                      type={showConfirmPassword ? 'text' : 'password'}
                      value={formData.confirmPassword}
                      onChange={handleChange}
                      onFocus={() => setFocusedField('confirmPassword')}
                      onBlur={() => setFocusedField(null)}
                      required
                      className="w-full pl-12 pr-12 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300"
                      placeholder="Confirm your password"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                      className="absolute inset-y-0 right-0 pr-4 flex items-center text-slate-500 hover:text-blue-400 transition-colors duration-200"
                    >
                      {showConfirmPassword ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                    </button>
                  </div>
                </div>
              </div>

              <button
                type="submit"
                disabled={isLoading}
                className="relative w-full py-4 px-6 overflow-hidden group mt-6"
              >
                <div className="absolute inset-0 bg-gradient-to-r from-blue-600 via-blue-500 to-indigo-600 rounded-xl transition-all duration-300 group-hover:from-blue-500 group-hover:via-blue-400 group-hover:to-indigo-500" />
                <div className="absolute inset-0 rounded-xl opacity-0 group-hover:opacity-100 transition-opacity duration-300 shadow-lg shadow-blue-500/50" />
                <div className="absolute inset-0 -translate-x-full group-hover:translate-x-full transition-transform duration-700 bg-gradient-to-r from-transparent via-white/20 to-transparent" />
                <span className="relative flex items-center justify-center gap-2 text-white font-semibold text-lg">
                  {isLoading ? (
                    <>
                      <Loader2 className="w-5 h-5 animate-spin" />
                      Creating Account...
                    </>
                  ) : (
                    <>
                      <UserPlus className="w-5 h-5" />
                      Create Account
                    </>
                  )}
                </span>
              </button>
            </form>

            <div className="mt-8 text-center">
              <p className="text-slate-400 text-sm">
                Already have an account?{' '}
                <Link
                  to="/login"
                  className="text-blue-400 hover:text-blue-300 font-medium transition-colors duration-200 hover:underline underline-offset-4"
                >
                  Sign In
                </Link>
              </p>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="mt-10 text-center space-y-2">
          <p className="text-slate-500 text-sm font-medium">
            Government of Nepal - Cybersecurity Division
          </p>
          <p className="text-slate-600 text-xs flex items-center justify-center gap-2">
            <Shield className="w-3 h-3" />
            New accounts require admin approval for elevated privileges.
          </p>
        </div>
      </div>

      <style>{`
        @keyframes grid-flow {
          0% { transform: translateY(0); }
          100% { transform: translateY(50px); }
        }
      `}</style>
    </div>
  );
}

// Reusable Input Field Component
function InputField({
  id,
  name,
  type,
  label,
  value,
  onChange,
  icon: Icon,
  placeholder,
  required,
  focused,
  onFocus,
  onBlur,
}: {
  id: string;
  name: string;
  type: string;
  label: string;
  value: string;
  onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
  icon: any;
  placeholder: string;
  required?: boolean;
  focused: boolean;
  onFocus: () => void;
  onBlur: () => void;
}) {
  return (
    <div className="space-y-2">
      <label htmlFor={id} className="block text-sm font-medium text-slate-300">
        {label} {required && '*'}
      </label>
      <div className="relative group">
        <div className={`absolute -inset-1 bg-gradient-to-r from-blue-500/50 to-purple-500/50 rounded-xl blur transition-opacity duration-300 ${focused ? 'opacity-100' : 'opacity-0'}`} />
        <div className="relative">
          <div className={`absolute inset-y-0 left-0 pl-4 flex items-center pointer-events-none transition-colors duration-300 ${focused ? 'text-blue-400' : 'text-slate-500'}`}>
            <Icon className="w-5 h-5" />
          </div>
          <input
            id={id}
            name={name}
            type={type}
            value={value}
            onChange={onChange}
            onFocus={onFocus}
            onBlur={onBlur}
            required={required}
            className="w-full pl-12 pr-4 py-3.5 bg-slate-800/50 border border-slate-600/50 rounded-xl text-white placeholder-slate-500 focus:outline-none focus:border-blue-500/50 focus:bg-slate-800/80 transition-all duration-300"
            placeholder={placeholder}
          />
        </div>
      </div>
    </div>
  );
}
