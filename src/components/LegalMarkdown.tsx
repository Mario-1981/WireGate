import React, { useRef, useState } from 'react';
import {
  Bold,
  Eye,
  Heading2,
  Italic,
  Link2,
  List,
  ListOrdered,
  Pencil,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';

/**
 * Strictly validates Markdown link targets to prevent javascript:, data:, or other unsafe schemes.
 * Allows only http:, https:, and mailto: URLs.
 */
export function getSafeMarkdownHref(raw: string): { href: string; isExternal: boolean } | null {
  const trimmed = raw.trim().replace(/^<|>$/g, '');
  if (!trimmed || trimmed.length > 1000) return null;
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return null;

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return { href: parsed.toString(), isExternal: true };
    }
    if (parsed.protocol === 'mailto:' && parsed.pathname.includes('@')) {
      return { href: parsed.toString(), isExternal: false };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Parses inline Markdown syntax (links, bold, italic, inline code, bare https/http URLs)
 * into safe React nodes without ever using dangerouslySetInnerHTML.
 */
function renderInlineMarkdown(text: string, keyPrefix: string, depth = 0): React.ReactNode[] {
  if (!text) return [];
  if (depth > 4) return [text];

  const nodes: React.ReactNode[] = [];
  let remaining = text;
  let idx = 0;

  // Ordered priority: inline code, markdown link, bold (** or __), italic (* or _), bare http(s) URL
  const tokenRegex =
    /`([^`\n]+)`|\[([^\]\n]+)\]\(([^)\s]+)\)|\*\*([^*\n]+)\*\*|__([^_\n]+)__|\*([^*\n]+)\*|(?<![\w])_([^_\n]+)_(?![\w])|(https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])/;

  while (remaining.length > 0) {
    const match = tokenRegex.exec(remaining);
    if (!match || match.index === undefined) {
      nodes.push(remaining);
      break;
    }

    if (match.index > 0) {
      nodes.push(remaining.slice(0, match.index));
    }

    const key = `${keyPrefix}-${idx++}`;

    if (match[1] !== undefined) {
      // `inline code`
      nodes.push(
        <code
          key={key}
          className="px-1.5 py-0.5 text-[12px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 rounded border border-slate-200/80 dark:border-slate-700"
        >
          {match[1]}
        </code>
      );
    } else if (match[2] !== undefined && match[3] !== undefined) {
      // [label](url)
      const label = match[2];
      const safe = getSafeMarkdownHref(match[3]);
      if (safe) {
        nodes.push(
          <a
            key={key}
            href={safe.href}
            target={safe.isExternal ? '_blank' : undefined}
            rel={safe.isExternal ? 'noopener noreferrer' : undefined}
            className="text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 underline underline-offset-2 font-medium break-words"
          >
            {renderInlineMarkdown(label, `${key}-a`, depth + 1)}
          </a>
        );
      } else {
        // Unsafe scheme -> render harmlessly as plain text
        nodes.push(match[0]);
      }
    } else if (match[4] !== undefined || match[5] !== undefined) {
      // **bold** or __bold__
      const inner = match[4] ?? match[5];
      nodes.push(
        <strong key={key} className="font-semibold text-slate-900 dark:text-slate-100">
          {renderInlineMarkdown(inner, `${key}-b`, depth + 1)}
        </strong>
      );
    } else if (match[6] !== undefined || match[7] !== undefined) {
      // *italic* or _italic_
      const inner = match[6] ?? match[7];
      nodes.push(
        <em key={key} className="italic">
          {renderInlineMarkdown(inner, `${key}-i`, depth + 1)}
        </em>
      );
    } else if (match[8] !== undefined) {
      // Bare http(s) URL
      const safe = getSafeMarkdownHref(match[8]);
      if (safe) {
        nodes.push(
          <a
            key={key}
            href={safe.href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 underline underline-offset-2 break-all"
          >
            {match[8]}
          </a>
        );
      } else {
        nodes.push(match[8]);
      }
    }

    remaining = remaining.slice(match.index + match[0].length);
  }

  return nodes;
}

function renderLinesWithBreaks(lines: string[], keyPrefix: string): React.ReactNode[] {
  const out: React.ReactNode[] = [];
  lines.forEach((line, i) => {
    if (i > 0) {
      out.push(<br key={`${keyPrefix}-br-${i}`} />);
    }
    out.push(...renderInlineMarkdown(line, `${keyPrefix}-l${i}`));
  });
  return out;
}

function parseTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('-')) return false;
  const cells = parseTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
}

interface LegalMarkdownProps {
  content: string;
  className?: string;
}

/**
 * Safe, React-element-only Markdown renderer for legal documents (Imprint, Privacy Policy, AGB).
 * Supports headings, paragraphs (preserving single line breaks for postal addresses),
 * ordered/unordered lists, blockquotes, horizontal rules, tables, bold, italic, inline code, and safe links.
 */
export const LegalMarkdown: React.FC<LegalMarkdownProps> = ({ content, className = '' }) => {
  const normalized = content.replace(/\r\n?/g, '\n');
  const lines = normalized.split('\n');
  const blocks: React.ReactNode[] = [];

  let i = 0;
  let blockKey = 0;

  const isBlockStart = (idx: number): boolean => {
    const line = lines[idx];
    if (line === undefined) return true;
    const trimmed = line.trim();
    if (!trimmed) return true;
    if (/^#{1,4}\s+/.test(trimmed)) return true;
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) return true;
    if (/^>\s?/.test(trimmed)) return true;
    if (/^[-*+]\s+/.test(trimmed)) return true;
    if (/^\d+\.\s+/.test(trimmed)) return true;
    if (trimmed.includes('|') && idx + 1 < lines.length && isTableSeparator(lines[idx + 1])) {
      return true;
    }
    return false;
  };

  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    const key = `md-${blockKey++}`;

    // Horizontal rule
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push(<hr key={key} className="border-t border-slate-200 dark:border-slate-800 my-4" />);
      i += 1;
      continue;
    }

    // Headings (# to ####)
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const text = headingMatch[2].replace(/\s+#+\s*$/, '').trim();
      const children = renderInlineMarkdown(text, key);
      if (level === 1) {
        blocks.push(
          <h1
            key={key}
            className="font-display text-lg font-bold text-slate-900 dark:text-slate-100 mt-5 first:mt-0 mb-2 pb-1.5 border-b border-slate-200 dark:border-slate-800"
          >
            {children}
          </h1>
        );
      } else if (level === 2) {
        blocks.push(
          <h2
            key={key}
            className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 mt-5 first:mt-0 mb-1.5"
          >
            {children}
          </h2>
        );
      } else if (level === 3) {
        blocks.push(
          <h3 key={key} className="text-sm font-semibold text-slate-900 dark:text-slate-100 mt-4 first:mt-0 mb-1">
            {children}
          </h3>
        );
      } else {
        blocks.push(
          <h4 key={key} className="text-xs font-semibold uppercase tracking-wide text-slate-700 dark:text-slate-300 mt-3 first:mt-0 mb-1">
            {children}
          </h4>
        );
      }
      i += 1;
      continue;
    }

    // Blockquote
    if (/^>\s?/.test(trimmed)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      blocks.push(
        <blockquote
          key={key}
          className="border-l-2 border-emerald-600/60 dark:border-emerald-500/60 bg-slate-50 dark:bg-slate-800/60 pl-3.5 pr-3 py-2 text-sm text-slate-700 dark:text-slate-300 rounded-r-md my-3"
        >
          {renderLinesWithBreaks(quoteLines, key)}
        </blockquote>
      );
      continue;
    }

    // Table
    if (trimmed.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = parseTableRow(trimmed);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
        rows.push(parseTableRow(lines[i]));
        i += 1;
      }
      blocks.push(
        <div key={key} className="overflow-x-auto my-3 border border-slate-200 dark:border-slate-800 rounded-lg">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 font-semibold">
                {headers.map((cell, ci) => (
                  <th key={`${key}-h-${ci}`} className="py-2 px-3">
                    {renderInlineMarkdown(cell, `${key}-h-${ci}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {rows.map((row, ri) => (
                <tr key={`${key}-r-${ri}`}>
                  {headers.map((_, ci) => (
                    <td key={`${key}-r-${ri}-c-${ci}`} className="py-2 px-3 text-slate-700 dark:text-slate-300 align-top">
                      {renderInlineMarkdown(row[ci] ?? '', `${key}-r-${ri}-c-${ci}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*+]\s+/, ''));
        i += 1;
      }
      blocks.push(
        <ul key={key} className="list-disc pl-5 space-y-1 text-sm text-slate-700 dark:text-slate-300 my-2.5">
          {items.map((item, idxItem) => (
            <li key={`${key}-li-${idxItem}`} className="leading-relaxed">
              {renderInlineMarkdown(item, `${key}-li-${idxItem}`)}
            </li>
          ))}
        </ul>
      );
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
        i += 1;
      }
      blocks.push(
        <ol key={key} className="list-decimal pl-5 space-y-1 text-sm text-slate-700 dark:text-slate-300 my-2.5">
          {items.map((item, idxItem) => (
            <li key={`${key}-ol-${idxItem}`} className="leading-relaxed">
              {renderInlineMarkdown(item, `${key}-ol-${idxItem}`)}
            </li>
          ))}
        </ol>
      );
      continue;
    }

    // Paragraph (preserve single newlines as <br /> for postal addresses etc.)
    const paraLines: string[] = [];
    while (i < lines.length && (paraLines.length === 0 || !isBlockStart(i))) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push(
      <p key={key} className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed my-2.5 first:mt-0 last:mb-0 break-words">
        {renderLinesWithBreaks(paraLines, key)}
      </p>
    );
  }

  return <div className={`space-y-0 ${className}`}>{blocks}</div>;
};

interface LegalMarkdownEditorProps {
  id: string;
  label: string;
  value: string;
  onChange: (next: string) => void;
  maxLength: number;
  rows?: number;
  placeholder: string;
  hint: string;
}

export const LegalMarkdownEditor: React.FC<LegalMarkdownEditorProps> = ({
  id,
  label,
  value,
  onChange,
  maxLength,
  rows = 6,
  placeholder,
  hint,
}) => {
  const { t } = useI18n();
  const [tab, setTab] = useState<'edit' | 'preview'>('edit');
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const applyFormat = (
    prefix: string,
    suffix: string,
    defaultPlaceholder: string,
    lineStartOnly = false
  ) => {
    const el = textareaRef.current;
    if (!el) return;
    const start = el.selectionStart ?? value.length;
    const end = el.selectionEnd ?? value.length;
    const selected = value.slice(start, end);

    let inserted: string;
    let cursorStart: number;
    let cursorEnd: number;

    if (lineStartOnly) {
      const needsNewline = start > 0 && value[start - 1] !== '\n';
      const lead = needsNewline ? '\n' : '';
      const body = selected || defaultPlaceholder;
      inserted = `${lead}${prefix}${body}${suffix}`;
      cursorStart = start + lead.length + prefix.length;
      cursorEnd = cursorStart + body.length;
    } else {
      const body = selected || defaultPlaceholder;
      inserted = `${prefix}${body}${suffix}`;
      cursorStart = start + prefix.length;
      cursorEnd = cursorStart + body.length;
    }

    const nextValue = `${value.slice(0, start)}${inserted}${value.slice(end)}`.slice(0, maxLength);
    onChange(nextValue);

    requestAnimationFrame(() => {
      if (textareaRef.current) {
        textareaRef.current.focus();
        textareaRef.current.setSelectionRange(
          Math.min(cursorStart, nextValue.length),
          Math.min(cursorEnd, nextValue.length)
        );
      }
    });
  };

  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor={id} className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          {label}
        </label>
        <div className="flex items-center gap-2.5">
          <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
            {value.length} / {maxLength}
          </span>
          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100 dark:bg-slate-800 p-0.5">
            <button
              type="button"
              onClick={() => setTab('edit')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors cursor-pointer ${
                tab === 'edit'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Pencil className="w-3 h-3" />
              <span>{t('imprint.mdTabEdit')}</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('preview')}
              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors cursor-pointer ${
                tab === 'preview'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Eye className="w-3 h-3" />
              <span>{t('imprint.mdTabPreview')}</span>
            </button>
          </div>
        </div>
      </div>

      {tab === 'edit' ? (
        <div className="border border-slate-300 dark:border-slate-700 rounded-lg overflow-hidden focus-within:border-emerald-700 dark:focus-within:border-emerald-500 bg-white dark:bg-slate-950">
          <div className="flex flex-wrap items-center gap-1 px-2 py-1.5 bg-slate-50 dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800">
            <button
              type="button"
              title={t('imprint.mdBtnHeading')}
              onClick={() => applyFormat('## ', '', t('imprint.mdPlaceholderHeading'), true)}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <Heading2 className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t('imprint.mdBtnHeading')}</span>
            </button>
            <button
              type="button"
              title={t('imprint.mdBtnBold')}
              onClick={() => applyFormat('**', '**', t('imprint.mdPlaceholderBold'))}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <Bold className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              title={t('imprint.mdBtnItalic')}
              onClick={() => applyFormat('*', '*', t('imprint.mdPlaceholderItalic'))}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <Italic className="w-3.5 h-3.5" />
            </button>
            <span className="w-px h-4 bg-slate-200 dark:bg-slate-700 mx-0.5" aria-hidden="true" />
            <button
              type="button"
              title={t('imprint.mdBtnList')}
              onClick={() => applyFormat('- ', '', t('imprint.mdPlaceholderList'), true)}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <List className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              title={t('imprint.mdBtnOrderedList')}
              onClick={() => applyFormat('1. ', '', t('imprint.mdPlaceholderList'), true)}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <ListOrdered className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              title={t('imprint.mdBtnLink')}
              onClick={() => applyFormat('[', '](https://example.com)', t('imprint.mdPlaceholderLink'))}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800 rounded cursor-pointer"
            >
              <Link2 className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t('imprint.mdBtnLink')}</span>
            </button>
            <span className="ml-auto text-[11px] text-slate-400 dark:text-slate-500 font-mono hidden md:inline">
              Markdown
            </span>
          </div>
          <textarea
            ref={textareaRef}
            id={id}
            rows={rows}
            maxLength={maxLength}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            placeholder={placeholder}
            className="w-full px-3 py-2.5 text-sm font-mono bg-transparent text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none leading-relaxed resize-y border-0"
          />
        </div>
      ) : (
        <div className="min-h-[150px] max-h-80 overflow-y-auto px-4 py-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60">
          {value.trim() ? (
            <LegalMarkdown content={value} />
          ) : (
            <p className="text-xs text-slate-400 dark:text-slate-500 italic">{t('imprint.mdPreviewEmpty')}</p>
          )}
        </div>
      )}

      <p className="text-[11px] text-slate-500 dark:text-slate-400">
        {hint} · {t('imprint.mdSyntaxHint')}
      </p>
    </div>
  );
};
