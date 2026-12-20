import React, { useCallback, useEffect, useState } from 'react';
import { Calendar, ChevronLeft, ChevronRight, Filter, Loader2, Search } from 'lucide-react';
import DashboardLayout from '../layouts/DashboardLayout';
import StatusBadge from '../components/StatusBadge';
import { extractErrorMessage, userApi } from '../services/api';

const STATUS_OPTIONS = ['All', 'Successful', 'Failed', 'Account Locked', 'Password Changed', 'Logout'];

export default function LoginHistoryPage() {
  const [records, setRecords] = useState([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('All');
  const [dateFilter, setDateFilter] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const { data } = await userApi.loginHistory({
        search,
        status: statusFilter,
        date: dateFilter,
        page,
        limit: 10,
      });
      setRecords(data?.records || []);
      setTotal(data?.total || 0);
      setTotalPages(Math.max(1, data?.totalPages || 1));
    } catch (err) {
      setError(extractErrorMessage(err, 'Failed to load login history.'));
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter, dateFilter, page]);

  useEffect(() => {
    fetchHistory();
  }, [fetchHistory]);

  return (
    <DashboardLayout>
      <div className="mx-auto max-w-7xl space-y-6">
        <div>
          <h1 className="text-2xl font-bold text-white sm:text-3xl">Login Activity History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Complete audit trail of authentication events associated with your account.
          </p>
        </div>

        {/* Filters */}
        <div className="glass-card p-4">
          <div className="grid gap-3 md:grid-cols-12">
            <div className="relative md:col-span-5">
              <Search size={16} className="absolute left-3.5 top-3 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search event type, status, or IP..."
                className="input-field pl-10"
              />
            </div>

            <div className="relative md:col-span-4">
              <Filter size={16} className="absolute left-3.5 top-3 text-slate-500" />
              <select
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setPage(1);
                }}
                className="input-field pl-10"
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt} value={opt} className="bg-navy-900">
                    {opt === 'All' ? 'All Statuses' : opt}
                  </option>
                ))}
              </select>
            </div>

            <div className="relative md:col-span-3">
              <Calendar size={16} className="absolute left-3.5 top-3 text-slate-500" />
              <input
                type="date"
                value={dateFilter}
                onChange={(e) => {
                  setDateFilter(e.target.value);
                  setPage(1);
                }}
                className="input-field pl-10"
              />
            </div>
          </div>
        </div>

        {error && (
          <div className="glass-card border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {/* Table */}
        <div className="glass-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-navy-900/80 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-5 py-3.5">Date</th>
                  <th className="px-5 py-3.5">Time (UTC)</th>
                  <th className="px-5 py-3.5">Username</th>
                  <th className="px-5 py-3.5">Login Status</th>
                  <th className="px-5 py-3.5">Event Type</th>
                  <th className="px-5 py-3.5">IP Address</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-10 text-center text-slate-400">
                      <span className="inline-flex items-center gap-2">
                        <Loader2 size={16} className="animate-spin text-cyber-electric" />
                        Loading records...
                      </span>
                    </td>
                  </tr>
                ) : records.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-10 text-center text-slate-400">
                      No matching login activity records found.
                    </td>
                  </tr>
                ) : (
                  records.map((r) => (
                    <tr key={r.id} className="transition hover:bg-navy-800/40">
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-300">{r.date}</td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-400">{r.time}</td>
                      <td className="px-5 py-3.5 font-medium text-white">{r.username}</td>
                      <td className="px-5 py-3.5">
                        <StatusBadge status={r.status} />
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-300">{r.eventType}</td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-400">
                        {r.ipAddress || 'Unavailable'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex flex-col items-center justify-between gap-3 border-t border-navy-800 px-5 py-3.5 text-xs text-slate-400 sm:flex-row">
            <span>
              Total records: <strong className="text-slate-200">{total}</strong> · Page{' '}
              <strong className="text-slate-200">{page}</strong> of{' '}
              <strong className="text-slate-200">{totalPages}</strong>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="btn-secondary !px-3 !py-1.5 !text-xs"
              >
                <ChevronLeft size={14} /> Prev
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="btn-secondary !px-3 !py-1.5 !text-xs"
              >
                Next <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>
      </div>
    </DashboardLayout>
  );
}
