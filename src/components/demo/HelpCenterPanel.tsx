import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  BookOpen,
  HelpCircle,
  Play,
  Search,
  Sparkles,
} from 'lucide-react';
import {
  EXAMPLE_INVESTIGATION_PROMPTS,
  HELP_CENTER_FAQS,
  TECHNICAL_GLOSSARY,
  TROUBLESHOOTING_GUIDE,
} from '../../data/demoCenterData';

interface HelpCenterPanelProps {
  onSelectExamplePrompt: (prompt: string, targetAgentId: string) => void;
}

export function HelpCenterPanel({ onSelectExamplePrompt }: HelpCenterPanelProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');

  const categories = useMemo(
    () => ['ALL', ...Array.from(new Set(HELP_CENTER_FAQS.map((f) => f.category)))],
    []
  );

  const filteredFaqs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return HELP_CENTER_FAQS.filter((item) => {
      if (selectedCategory !== 'ALL' && item.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        item.question.toLowerCase().includes(q) ||
        item.answer.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [searchQuery, selectedCategory]);

  return (
    <div className="space-y-8">
      {/* Quick Start & Clickable Example Investigation Prompts */}
      <section className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
          <Sparkles className="w-4 h-4" aria-hidden="true" />
          <span>Documentation &amp; Quick Start</span>
        </div>
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Example Investigation Prompts (Click to Run in Sentinel)
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Select any prompt below to populate the Sentinel investigation console and execute real backend checks.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {EXAMPLE_INVESTIGATION_PROMPTS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectExamplePrompt(item.prompt, item.targetAgentId)}
              className="text-left p-3.5 rounded-lg bg-[#070B14] border border-slate-800 hover:border-cyan-500/50 transition-colors flex items-start justify-between gap-3 group"
            >
              <div className="space-y-1">
                <div className="text-xs font-medium text-slate-100 group-hover:text-cyan-300 transition-colors">
                  &ldquo;{item.prompt}&rdquo;
                </div>
                <div className="font-mono text-[11px] text-slate-400">
                  {item.targetAgentId} · {item.focus}
                </div>
              </div>
              <span className="inline-flex items-center gap-1 px-2 py-1 rounded bg-blue-600/20 border border-blue-500/40 text-[11px] font-medium text-blue-200 shrink-0">
                <Play className="w-3 h-3" aria-hidden="true" />
                <span>Run</span>
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Searchable 11-Question FAQ */}
      <section className="ops-surface rounded-lg p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
              <HelpCircle className="w-4 h-4" aria-hidden="true" />
              <span>Help Center &amp; Architecture FAQ</span>
            </div>
            <h2 className="text-lg font-semibold text-slate-100">
              Frequently Asked Questions ({filteredFaqs.length} of {HELP_CENTER_FAQS.length})
            </h2>
          </div>

          <div className="flex flex-col sm:flex-row gap-2 w-full md:w-auto">
            <div className="relative flex-1 sm:w-64">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" aria-hidden="true" />
              <input
                type="search"
                aria-label="Search Help Center FAQ"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search security topics..."
                className="w-full pl-9 pr-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
            <select
              aria-label="Filter FAQ by category"
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value)}
              className="px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            >
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat === 'ALL' ? 'All Topics' : cat}
                </option>
              ))}
            </select>
          </div>
        </div>

        {filteredFaqs.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-400 border border-slate-800 rounded-md bg-[#070B14]">
            No FAQ entries match &ldquo;{searchQuery}&rdquo;. Try searching for gateway, sentinel, delegation, approval, or audit.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {filteredFaqs.map((faq) => (
              <article
                key={faq.id}
                className="p-4 rounded-lg bg-[#070B14] border border-slate-800/90 space-y-2"
              >
                <div className="font-mono text-[10px] uppercase text-cyan-400">{faq.category}</div>
                <h3 className="text-sm font-semibold text-slate-100">{faq.question}</h3>
                <p className="text-xs text-slate-300 leading-relaxed">{faq.answer}</p>
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Technical Glossary + Troubleshooting Guide */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Technical Glossary</h2>
          </div>
          <dl className="divide-y divide-slate-800/80">
            {TECHNICAL_GLOSSARY.map((item) => (
              <div key={item.term} className="py-3 space-y-1">
                <dt className="text-xs font-semibold text-cyan-300 font-mono">{item.term}</dt>
                <dd className="text-xs text-slate-300 leading-relaxed">{item.definition}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Troubleshooting Guide</h2>
          </div>
          <div className="space-y-3">
            {TROUBLESHOOTING_GUIDE.map((item) => (
              <div
                key={item.issue}
                className="p-3.5 rounded-lg bg-[#070B14] border border-slate-800 space-y-1.5"
              >
                <h3 className="text-xs font-semibold text-slate-100">{item.issue}</h3>
                <p className="text-xs text-slate-400">
                  <span className="font-medium text-slate-300">Cause:</span> {item.cause}
                </p>
                <p className="text-xs text-emerald-300">
                  <span className="font-medium text-emerald-200">Resolution:</span> {item.resolution}
                </p>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
