import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AlertCircle, ChevronDown, Plus, Search, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  ipv4UsableHostCount,
  listFreeIpv4Subnets,
  listFreeIpv6Subnets,
  validateFreeIpv4Candidate,
  validateFreeIpv6Candidate,
  type SubnetCandidateClient,
} from '../lib/wireguard';

interface FreeSubnetPickerProps {
  family: 'ipv4' | 'ipv6';
  poolCidr: string;
  tunnelCidr?: string;
  prefixLength: number;
  onPrefixLengthChange: (nextPrefix: number) => void;
  allowedPrefixes: number[];
  selectedSubnets: string[];
  onChange: (nextSubnets: string[]) => void;
  otherClients: SubnetCandidateClient[];
  label: string;
  hint?: string;
  idPrefix: string;
}

export const FreeSubnetPicker: React.FC<FreeSubnetPickerProps> = ({
  family,
  poolCidr,
  tunnelCidr,
  prefixLength,
  onPrefixLengthChange,
  allowedPrefixes,
  selectedSubnets,
  onChange,
  otherClients,
  label,
  hint,
  idPrefix,
}) => {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutsideClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, [open]);

  const excludeCidrs = useMemo(() => {
    const list = [...selectedSubnets];
    if (tunnelCidr?.trim()) {
      list.push(tunnelCidr.trim());
    }
    return list;
  }, [selectedSubnets, tunnelCidr]);

  const freeResult = useMemo(() => {
    if (family === 'ipv4') {
      return listFreeIpv4Subnets(poolCidr, otherClients, prefixLength, excludeCidrs, query, 50);
    }
    return listFreeIpv6Subnets(poolCidr, otherClients, prefixLength, excludeCidrs, query, 50);
  }, [family, poolCidr, otherClients, prefixLength, excludeCidrs, query]);

  const nextAvailableCidr = useMemo(() => {
    if (!query.trim()) {
      return freeResult.items[0] || '';
    }
    const unfiltered =
      family === 'ipv4'
        ? listFreeIpv4Subnets(poolCidr, otherClients, prefixLength, excludeCidrs, '', 1)
        : listFreeIpv6Subnets(poolCidr, otherClients, prefixLength, excludeCidrs, '', 1);
    return unfiltered.items[0] || '';
  }, [family, poolCidr, otherClients, prefixLength, excludeCidrs, query, freeResult.items]);

  const customCandidate = useMemo(() => {
    const trimmed = query.trim();
    if (!trimmed || !trimmed.includes('/')) return null;
    const validation =
      family === 'ipv4'
        ? validateFreeIpv4Candidate(trimmed, otherClients, selectedSubnets, tunnelCidr)
        : validateFreeIpv6Candidate(trimmed, otherClients, selectedSubnets, tunnelCidr);
    const alreadyInFreeList =
      validation.canonical &&
      freeResult.items.some((item) => item.toLowerCase() === validation.canonical!.toLowerCase());
    if (alreadyInFreeList) return null;
    return {
      ...validation,
      looksComplete: /\/\d+$/.test(trimmed),
    };
  }, [query, family, otherClients, selectedSubnets, tunnelCidr, freeResult.items]);

  const handleAddSubnet = (cidr: string) => {
    if (!cidr) return;
    if (selectedSubnets.some((s) => s.toLowerCase() === cidr.toLowerCase())) return;
    onChange([...selectedSubnets, cidr]);
    setQuery('');
    setOpen(false);
  };

  const handleRemoveSubnet = (cidr: string) => {
    onChange(selectedSubnets.filter((s) => s !== cidr));
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpen(false);
      return;
    }
    if (e.key === 'Enter') {
      e.preventDefault();
      if (customCandidate?.valid && customCandidate.canonical) {
        handleAddSubnet(customCandidate.canonical);
      } else if (freeResult.items.length > 0) {
        handleAddSubnet(freeResult.items[0]);
      }
    }
  };

  const placeholder =
    family === 'ipv4'
      ? t('subnetPicker.filterPlaceholderIpv4')
      : t('subnetPicker.filterPlaceholderIpv6');

  return (
    <div ref={containerRef} className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor={`${idPrefix}-filter`} className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
        </label>
        <div className="inline-flex items-center gap-1.5">
          <select
            id={`${idPrefix}-prefix`}
            aria-label={
              family === 'ipv4'
                ? t('clientModals.ipv4SubnetSizeLabel')
                : t('clientModals.subnetPrefixAria')
            }
            value={prefixLength}
            onChange={(e) => onPrefixLengthChange(Number(e.target.value))}
            className="px-2 py-1 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
          >
            {allowedPrefixes.map((prefix) => (
              <option key={prefix} value={prefix}>
                {family === 'ipv4'
                  ? `/${prefix} (${ipv4UsableHostCount(prefix).toLocaleString()} ${t('server.ipv4HostsUnit')})`
                  : `/${prefix} (${Math.pow(2, 64 - prefix)} × /64)`}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={!nextAvailableCidr}
            onClick={() => handleAddSubnet(nextAvailableCidr)}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-md hover:bg-emerald-100 dark:hover:bg-emerald-950/70 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3 h-3" />
            <span>{t('subnetPicker.quickAddNext', { prefix: prefixLength })}</span>
          </button>
        </div>
      </div>

      {selectedSubnets.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {selectedSubnets.map((cidr) => (
            <span
              key={cidr}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono font-semibold text-emerald-900 dark:text-emerald-200 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-md"
            >
              <span>{cidr}</span>
              <button
                type="button"
                onClick={() => handleRemoveSubnet(cidr)}
                aria-label={t('subnetPicker.removeSubnet', { cidr })}
                className="text-emerald-700 dark:text-emerald-400 hover:text-red-700 dark:hover:text-red-400 transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </span>
          ))}
        </div>
      ) : (
        <div className="text-[11px] text-slate-500 dark:text-slate-400">
          {t('subnetPicker.noneSelected')}
        </div>
      )}

      <div className="border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 focus-within:border-emerald-700 dark:focus-within:border-emerald-500 focus-within:ring-2 focus-within:ring-emerald-600/15 overflow-hidden">
        <div className="flex items-center gap-1.5 px-2.5 py-1.5">
          <Search className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
          <input
            id={`${idPrefix}-filter`}
            type="text"
            role="combobox"
            aria-expanded={open}
            aria-controls={`${idPrefix}-listbox`}
            aria-autocomplete="list"
            value={query}
            onFocus={() => setOpen(true)}
            onChange={(e) => {
              setQuery(e.target.value);
              if (!open) setOpen(true);
            }}
            onKeyDown={handleKeyDown}
            placeholder={placeholder}
            className="w-full text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:font-sans placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none bg-transparent"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              aria-label={t('subnetPicker.clearFilter')}
              className="p-0.5 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            onClick={() => setOpen((prev) => !prev)}
            aria-label={open ? t('subnetPicker.closeDropdown') : t('subnetPicker.openDropdown')}
            className="inline-flex items-center gap-1 pl-1.5 pr-0.5 border-l border-slate-200 dark:border-slate-800 text-[11px] font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer whitespace-nowrap"
          >
            <span>{t('subnetPicker.freeTabLabel')}</span>
            <ChevronDown
              className={`w-3.5 h-3.5 transition-transform ${open ? 'rotate-180' : ''}`}
            />
          </button>
        </div>

        {open && (
          <div
            id={`${idPrefix}-listbox`}
            role="listbox"
            className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/70"
          >
            <div className="px-3 py-1.5 border-b border-slate-200/80 dark:border-slate-800 flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
              <span className="font-mono truncate">
                {t('subnetPicker.poolHeader', { pool: poolCidr, prefix: prefixLength })}
              </span>
              <span className="shrink-0 font-medium tabular-nums">
                {freeResult.hasMore
                  ? t('subnetPicker.matchesMore', { count: freeResult.items.length })
                  : t('subnetPicker.matchesCount', { count: freeResult.items.length })}
              </span>
            </div>

            {customCandidate && (
              <div className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950">
                {customCandidate.valid && customCandidate.canonical ? (
                  <button
                    type="button"
                    onClick={() => handleAddSubnet(customCandidate.canonical!)}
                    className="w-full px-3 py-2 flex items-center justify-between gap-2 text-left text-xs bg-emerald-50/70 dark:bg-emerald-950/40 hover:bg-emerald-50 dark:hover:bg-emerald-950/60 text-emerald-900 dark:text-emerald-200 transition-colors cursor-pointer"
                  >
                    <span className="font-mono font-semibold inline-flex items-center gap-1.5">
                      <Plus className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                      {customCandidate.canonical}
                    </span>
                    <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                      {t('subnetPicker.customFreeBadge')}
                    </span>
                  </button>
                ) : customCandidate.conflict ? (
                  <div className="px-3 py-2 flex items-start gap-2 text-xs text-red-800 dark:text-red-200 bg-red-50 dark:bg-red-950/40">
                    <AlertCircle className="w-3.5 h-3.5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
                    <span>
                      {t('subnetPicker.conflictError', {
                        cidr: customCandidate.canonical || query.trim(),
                        conflict: customCandidate.conflict,
                      })}
                    </span>
                  </div>
                ) : customCandidate.looksComplete ? (
                  <div className="px-3 py-2 flex items-start gap-2 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40">
                    <AlertCircle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                    <span>
                      {family === 'ipv4'
                        ? t('subnetPicker.invalidCustomIpv4')
                        : t('subnetPicker.invalidCustomIpv6')}
                    </span>
                  </div>
                ) : null}
              </div>
            )}

            {freeResult.items.length > 0 ? (
              <div className="max-h-44 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800 bg-white dark:bg-slate-950">
                {freeResult.items.map((cidr) => (
                  <button
                    key={cidr}
                    type="button"
                    role="option"
                    aria-selected={false}
                    onClick={() => handleAddSubnet(cidr)}
                    className="w-full px-3 py-1.5 flex items-center justify-between gap-2 text-left text-xs hover:bg-emerald-50/80 dark:hover:bg-emerald-950/40 transition-colors cursor-pointer"
                  >
                    <span className="font-mono text-slate-800 dark:text-slate-200">{cidr}</span>
                    <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                      {t('subnetPicker.selectAction')}
                    </span>
                  </button>
                ))}
                {freeResult.hasMore && (
                  <div className="px-3 py-1.5 text-[11px] text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-900 text-center">
                    {t('subnetPicker.refineFilterHint')}
                  </div>
                )}
              </div>
            ) : !customCandidate?.valid ? (
              <div className="px-3 py-3 text-xs text-slate-500 dark:text-slate-400 bg-white dark:bg-slate-950 text-center">
                {query.trim()
                  ? t('subnetPicker.noMatchesForQuery')
                  : t('subnetPicker.poolExhausted', { prefix: prefixLength })}
              </div>
            ) : null}
          </div>
        )}
      </div>

      {hint && <p className="text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>}
    </div>
  );
};
