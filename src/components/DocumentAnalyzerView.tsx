import { useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  FileSearch,
  FileText,
  Send,
  ShieldAlert,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  DocumentAnalysisRecord,
  DocumentAnalysisResponse,
  LocalFileForensicReport,
  QaMessage,
  SeverityLevel,
} from '../types';
import {
  MAX_ANY_FILE_BYTES,
  MAX_DOC_INLINE_BYTES,
  formatBytes,
  getMimeTypeForDocument,
} from '../utils/threatEngine';
import { inspectFileLocally } from '../utils/fileForensics';

interface DocumentAnalyzerViewProps {
  history: DocumentAnalysisRecord[];
  onAnalysisSaved: (result: DocumentAnalysisResponse) => Promise<void>;
  onDeleteHistoryItem: (id: string) => Promise<void>;
}

function riskMeta(level: SeverityLevel) {
  if (level === 'malicious') {
    return { label: 'Kritik Risk', className: 'text-red-700', Icon: ShieldAlert };
  }
  if (level === 'suspicious') {
    return { label: 'Şüpheli', className: 'text-amber-700', Icon: AlertTriangle };
  }
  return { label: 'Güvenli', className: 'text-emerald-700', Icon: CheckCircle2 };
}

function formatDate(raw: unknown): string {
  if (!raw) return '—';
  try {
    const maybeTs = raw as { toDate?: () => Date };
    const date = typeof maybeTs.toDate === 'function' ? maybeTs.toDate() : new Date(String(raw));
    return new Intl.DateTimeFormat('tr-TR', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return '—';
  }
}

function canUseInlineDocumentAnalysis(file: File): boolean {
  return Boolean(getMimeTypeForDocument(file.name, file.type)) && file.size <= MAX_DOC_INLINE_BYTES;
}

function buildForensicContextText(
  result: DocumentAnalysisResponse,
  forensic?: LocalFileForensicReport
): string {
  const lines = [
    `Dosya Adı: ${result.fileName}`,
    `Boyut: ${formatBytes(result.fileSizeBytes)}`,
    `MIME Türü: ${result.mimeType}`,
    `Risk Seviyesi: ${result.securityAssessment.riskLevel} (${result.securityAssessment.riskScore}/100)`,
    `Karar: ${result.securityAssessment.verdict}`,
    `Özet: ${result.summary}`,
  ];

  if (forensic) {
    lines.push(
      `Gerçek İmza (Magic Bytes): ${forensic.detectedType}`,
      `SHA-256 (${forensic.hashMode === 'full' ? 'Tam Dosya' : 'Çoklu Bölüm Parmak İzi'}): ${forensic.sha256}`,
      `Entropi: ${forensic.entropy} / 8.00`,
      `Uzantı Sahteciliği: ${forensic.extensionSpoofed ? 'Evet' : 'Hayır'}`,
      `Çift Uzantı: ${forensic.doubleExtension ? 'Evet' : 'Hayır'}`
    );
    if (forensic.suspiciousIndicators.length > 0) {
      lines.push(`Şüpheli İpuçları: ${forensic.suspiciousIndicators.join('; ')}`);
    }
    if (forensic.extractedUrls.length > 0) {
      lines.push(`Bulunan Bağlantılar: ${forensic.extractedUrls.join(', ')}`);
    }
    if (forensic.textPreview) {
      lines.push(`İçerik Önizlemesi:\n${forensic.textPreview.slice(0, 6000)}`);
    }
  }

  if (result.securityAssessment.findings.length > 0) {
    lines.push(`Güvenlik Bulguları: ${result.securityAssessment.findings.join(' | ')}`);
  }
  if (result.securityAssessment.recommendations.length > 0) {
    lines.push(`Öneriler: ${result.securityAssessment.recommendations.join(' | ')}`);
  }

  return lines.join('\n').slice(0, 18000);
}

export function DocumentAnalyzerView({
  history,
  onAnalysisSaved,
  onDeleteHistoryItem,
}: DocumentAnalyzerViewProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [scanProgress, setScanProgress] = useState<number>(0);
  const [scanStage, setScanStage] = useState<string>('');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [result, setResult] = useState<DocumentAnalysisResponse | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  // Grounded Q&A state
  const [question, setQuestion] = useState('');
  const [isAsking, setIsAsking] = useState(false);
  const [qaMessages, setQaMessages] = useState<QaMessage[]>([]);

  const handleSelectFile = (file: File | null) => {
    setError(null);
    setNotice(null);
    if (!file) return;
    if (file.size > MAX_ANY_FILE_BYTES) {
      setError('Dosya boyutu en fazla 10 GB olabilir.');
      return;
    }
    setSelectedFile(file);
    setResult(null);
    setQaMessages([]);
    setScanProgress(0);
    setScanStage('');
    setCopiedHash(false);
  };

  const handleCopyHash = async (hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Clipboard may be blocked inside restricted frames
    }
  };

  const handleAnalyze = async () => {
    if (!selectedFile) {
      setError('Lütfen önce incelenecek bir dosya seçin.');
      return;
    }

    setIsAnalyzing(true);
    setError(null);
    setNotice(null);
    setScanProgress(5);
    setScanStage('Dosya başlığı ve SHA-256 parmak izi okunuyor...');

    try {
      // 1. Always run fast, memory-safe local binary/magic-byte/entropy inspection (supports ALL file types up to 10 GB)
      const forensic = await inspectFileLocally(selectedFile, (pct) => {
        setScanProgress(Math.min(75, Math.round(pct * 0.75)));
      });

      const useInline = canUseInlineDocumentAnalysis(selectedFile);

      if (useInline) {
        // 2a. Small PDF/DOCX/XLSX/PPTX (<= 15 MB): full Gemini document upload
        setScanStage('Belge içeriği yapay zeka ile derin inceleniyor...');
        setScanProgress(85);

        const formData = new FormData();
        formData.append('file', selectedFile);

        const res = await fetch('/api/documents/analyze', {
          method: 'POST',
          body: formData,
        });
        const json = (await res.json()) as DocumentAnalysisResponse & { error?: string };
        if (!res.ok) {
          throw new Error(json.error || 'Belge analizi sırasında bir hata oluştu.');
        }

        // Preserve local spoofing warning if a PDF/DOCX disguised an executable!
        const mergedScore = forensic.extensionSpoofed
          ? Math.max(json.securityAssessment.riskScore, forensic.heuristicRiskScore)
          : json.securityAssessment.riskScore;
        const mergedLevel: SeverityLevel =
          mergedScore >= 60 ? 'malicious' : mergedScore >= 25 ? 'suspicious' : 'safe';

        const enriched: DocumentAnalysisResponse = {
          ...json,
          analysisMode: 'inline_document',
          forensicReport: forensic,
          securityAssessment: {
            ...json.securityAssessment,
            riskScore: mergedScore,
            riskLevel: mergedLevel,
            findings: Array.from(
              new Set([
                ...(forensic.extensionSpoofed ? forensic.findings : []),
                ...json.securityAssessment.findings,
              ])
            ).slice(0, 12),
          },
        };

        setScanProgress(100);
        setResult(enriched);
        await onAnalysisSaved(enriched);
      } else {
        // 2b. ANY file type (.exe, .msi, .dll, .apk, .zip, scripts, etc.) OR files > 15 MB up to 10 GB:
        // Never upload raw GB binaries — send only the tiny forensic JSON report for AI interpretation!
        setScanStage('Statik bulgular yapay zeka ile değerlendiriliyor...');
        setScanProgress(86);

        let finalResult: DocumentAnalysisResponse | null = null;

        try {
          const res = await fetch('/api/documents/analyze-metadata', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(forensic),
          });
          const json = (await res.json()) as DocumentAnalysisResponse & { error?: string };
          if (res.ok) {
            finalResult = {
              ...json,
              analysisMode: 'forensic_metadata',
              forensicReport: forensic,
            };
          } else {
            setNotice(
              `Yerel imza taraması tamamlandı. Yapay zeka yorum katmanı geçici olarak kullanılamadı: ${json.error || 'Bilinmeyen hata'}`
            );
          }
        } catch {
          setNotice(
            'Yerel imza taraması tamamlandı. Yapay zeka yorum servisine ulaşılamadığı için doğrudan statik analiz sonucu gösteriliyor.'
          );
        }

        if (!finalResult) {
          finalResult = {
            fileName: forensic.fileName,
            mimeType: forensic.mimeType,
            fileSizeBytes: forensic.fileSizeBytes,
            analysisMode: 'forensic_metadata',
            forensicReport: forensic,
            summary: `${forensic.detectedType} türünde dosya (${formatBytes(forensic.fileSizeBytes)}) tarayıcıda parça bazlı statik imza, entropi ve şüpheli komut kontrolünden geçirildi.`,
            keyPoints: [
              `Tespit edilen gerçek dosya imzası: ${forensic.detectedType}`,
              `Shannon entropisi: ${forensic.entropy.toFixed(2)} / 8.00${forensic.isPackedLikely ? ' (sıkıştırılmış/şifreli olası)' : ''}`,
              forensic.hashMode === 'full'
                ? 'Dosyanın tamamı üzerinden SHA-256 özeti hesaplandı.'
                : 'Büyük dosya boyutu nedeniyle çoklu bölüm SHA-256 parmak izi hesaplandı.',
            ],
            extractedData: [
              { label: 'Dosya Uzantısı', value: forensic.extension },
              { label: 'Gerçek İmza', value: forensic.detectedType },
              { label: 'Boyut', value: formatBytes(forensic.fileSizeBytes) },
              { label: 'Entropi', value: `${forensic.entropy.toFixed(2)} / 8.00` },
            ],
            securityAssessment: {
              riskLevel: forensic.heuristicRiskLevel,
              riskScore: forensic.heuristicRiskScore,
              verdict: forensic.verdict,
              findings: forensic.findings,
              recommendations: forensic.recommendations,
            },
          };
        }

        setScanProgress(100);
        setResult(finalResult);
        await onAnalysisSaved(finalResult);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dosya incelenemedi.');
    } finally {
      setIsAnalyzing(false);
      setScanStage('');
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = question.trim();
    if (!selectedFile || !trimmed || isAsking) return;

    setIsAsking(true);
    setError(null);
    const nowLabel = new Intl.DateTimeFormat('tr-TR', {
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date());

    setQaMessages((prev) => [...prev, { role: 'user', text: trimmed, timestamp: nowLabel }]);
    setQuestion('');

    try {
      const useInline = canUseInlineDocumentAnalysis(selectedFile);
      let res: Response;

      if (useInline) {
        const formData = new FormData();
        formData.append('file', selectedFile);
        formData.append('question', trimmed);
        res = await fetch('/api/documents/ask', {
          method: 'POST',
          body: formData,
        });
      } else {
        if (!result) {
          throw new Error('Önce dosyayı inceleyin; ardından analiz bulguları hakkında soru sorabilirsiniz.');
        }
        res = await fetch('/api/documents/ask-metadata', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            question: trimmed,
            forensicSummary: buildForensicContextText(result, result.forensicReport),
          }),
        });
      }

      const json = (await res.json()) as { answer?: string; error?: string };
      if (!res.ok) {
        throw new Error(json.error || 'Soru yanıtlanamadı.');
      }

      setQaMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: json.answer || 'Dosya üzerinden yanıt üretilemedi.',
          timestamp: nowLabel,
        },
      ]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Soru yanıtlanamadı.');
    } finally {
      setIsAsking(false);
    }
  };

  const selectedInlineMode = selectedFile ? canUseInlineDocumentAnalysis(selectedFile) : false;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
      {/* Main upload & analysis column */}
      <div className="xl:col-span-8 space-y-6">
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 mb-5">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Her Türlü Dosya Güvenlik Analizi
              </h2>
              <p className="text-xs text-slate-600 mt-1">
                Çalıştırılabilir dosyalar (.exe, .msi, .dll, .apk), betikler, arşivler ve belgeler dahil tüm dosya türleri incelenir (en fazla 10 GB). Büyük dosyalar ve ikili programlar sunucuya yüklenmeden tarayıcıda parça bazlı imza, entropi ve SHA-256 kontrolünden geçirilir.
              </p>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              const file = e.dataTransfer.files?.[0] || null;
              handleSelectFile(file);
            }}
            className={`border border-dashed rounded-xl p-8 text-center transition-colors ${
              isDragging
                ? 'border-blue-600 bg-blue-50/50'
                : 'border-slate-300 bg-slate-50/60'
            }`}
          >
            <input
              ref={fileInputRef}
              id="doc-file-input"
              type="file"
              onChange={(e) => handleSelectFile(e.target.files?.[0] || null)}
              className="sr-only"
            />

            <Upload className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            {selectedFile ? (
              <div>
                <p className="text-sm font-semibold text-slate-900 break-all">{selectedFile.name}</p>
                <p className="text-xs font-mono text-slate-500 mt-1 tabular-nums">
                  {formatBytes(selectedFile.size)}
                </p>
                <p className="text-xs text-slate-600 mt-1.5">
                  {selectedInlineMode
                    ? 'Mod: Derin belge incelemesi + yerel imza kontrolü'
                    : 'Mod: Yerel parça bazlı imza / entropi / SHA-256 taraması + yapay zeka bulgu yorumu'}
                </p>
              </div>
            ) : (
              <div>
                <p className="text-sm font-medium text-slate-800">
                  Dosyanızı buraya sürükleyin veya cihazınızdan seçin
                </p>
                <p className="text-xs text-slate-500 mt-1">
                  Desteklenen türler: Tüm dosya türleri (.exe, .dll, .msi, .apk, .zip, .pdf, .docx, .xlsx, .pptx, .ps1 vb.) — en fazla 10 GB
                </p>
              </div>
            )}

            {isAnalyzing && (
              <div className="mt-5 max-w-md mx-auto">
                <div className="flex items-center justify-between text-xs text-slate-600 mb-1.5">
                  <span>{scanStage || 'İnceleniyor...'}</span>
                  <span className="font-mono tabular-nums">%{scanProgress}</span>
                </div>
                <div className="h-2 bg-slate-200 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-700 transition-all duration-300"
                    style={{ width: `${scanProgress}%` }}
                  />
                </div>
              </div>
            )}

            <div className="mt-5 flex items-center justify-center gap-3 flex-wrap">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer"
              >
                {selectedFile ? 'Dosya Değiştir' : 'Dosya Seç'}
              </button>
              <button
                type="button"
                onClick={handleAnalyze}
                disabled={!selectedFile || isAnalyzing}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer disabled:opacity-50"
              >
                <FileSearch className="w-4 h-4" />
                {isAnalyzing ? 'Taranıyor...' : 'Dosyayı İncele'}
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="mt-4 px-4 py-3 text-sm text-red-800 bg-red-50 border border-red-200 rounded-lg"
            >
              {error}
            </div>
          )}

          {notice && (
            <div
              role="status"
              className="mt-4 px-4 py-3 text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg"
            >
              {notice}
            </div>
          )}
        </section>

        {/* Analysis output */}
        {result && (() => {
          const meta = riskMeta(result.securityAssessment.riskLevel);
          const forensic = result.forensicReport;
          return (
            <section className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-200 overflow-hidden">
              {/* Security verdict header */}
              <div className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className={`inline-flex items-center gap-1.5 text-xs font-semibold ${meta.className}`}>
                    <meta.Icon className="w-4 h-4" />
                    <span>{meta.label}</span>
                    <span aria-hidden="true" className="text-slate-300">·</span>
                    <span className="font-mono text-slate-700 tabular-nums">
                      Risk {result.securityAssessment.riskScore}/100
                    </span>
                  </div>
                  <h3 className="mt-1.5 text-base font-semibold text-slate-900">
                    {result.securityAssessment.verdict}
                  </h3>
                  <p className="mt-0.5 text-xs text-slate-500 break-all">
                    {result.fileName} · {formatBytes(result.fileSizeBytes)}
                  </p>
                </div>
              </div>

              {/* Local binary / forensic signature strip */}
              {forensic && (
                <div className="px-6 py-4 bg-slate-50/70 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
                  <div>
                    <p className="text-slate-500">Gerçek Dosya İmzası</p>
                    <p className="font-medium text-slate-900 mt-0.5">{forensic.detectedType}</p>
                  </div>
                  <div>
                    <p className="text-slate-500">Entropi (Sıkıştırma İndeksi)</p>
                    <p className="font-mono text-slate-900 mt-0.5 tabular-nums">
                      {forensic.entropy.toFixed(2)} / 8.00
                      {forensic.isPackedLikely ? ' · Packed olası' : ''}
                    </p>
                  </div>
                  <div>
                    <p className="text-slate-500">
                      {forensic.hashMode === 'full' ? 'SHA-256 (Tam Dosya)' : 'SHA-256 (Çoklu Bölüm İzi)'}
                    </p>
                    <div className="flex items-center gap-1.5 mt-0.5">
                      <span
                        className="font-mono text-[11px] text-slate-800 truncate"
                        title={forensic.sha256}
                      >
                        {forensic.sha256}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopyHash(forensic.sha256)}
                        aria-label="SHA-256 değerini kopyala"
                        className="text-slate-400 hover:text-slate-700 cursor-pointer shrink-0"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                      {copiedHash && (
                        <span className="text-[11px] text-emerald-700 whitespace-nowrap">Kopyalandı</span>
                      )}
                    </div>
                  </div>
                </div>
              )}

              {/* Summary & Key points */}
              <div className="p-6 space-y-4">
                <div>
                  <h4 className="text-xs font-semibold text-slate-900 mb-1.5">Özet</h4>
                  <p className="text-sm text-slate-700 leading-relaxed">{result.summary}</p>
                </div>

                {result.keyPoints.length > 0 && (
                  <div>
                    <h4 className="text-xs font-semibold text-slate-900 mb-2">Kilit Noktalar</h4>
                    <ul className="space-y-1.5 text-sm text-slate-700 list-disc pl-5">
                      {result.keyPoints.map((pt, i) => (
                        <li key={i}>{pt}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              {/* Extracted structured data */}
              {result.extractedData.length > 0 && (
                <div className="p-6">
                  <h4 className="text-xs font-semibold text-slate-900 mb-3">
                    Çıkarılan Teknik ve Yapılandırılmış Veriler
                  </h4>
                  <div className="border border-slate-200 rounded-lg overflow-hidden">
                    <table className="w-full text-sm">
                      <tbody className="divide-y divide-slate-200">
                        {result.extractedData.map((row, idx) => (
                          <tr key={idx}>
                            <td className="px-4 py-2.5 text-xs font-medium text-slate-600 bg-slate-50 w-1/3">
                              {row.label}
                            </td>
                            <td className="px-4 py-2.5 text-xs text-slate-900 font-mono tabular-nums break-words">
                              {row.value}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Security findings & recommendations */}
              <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                  <h4 className="text-xs font-semibold text-slate-900 mb-2">Güvenlik Bulguları</h4>
                  {result.securityAssessment.findings.length === 0 ? (
                    <p className="text-xs text-slate-500">Özel bir risk bulgusu tespit edilmedi.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs text-slate-700 list-disc pl-4">
                      {result.securityAssessment.findings.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  )}
                </div>
                <div>
                  <h4 className="text-xs font-semibold text-slate-900 mb-2">Önerilen Adımlar</h4>
                  {result.securityAssessment.recommendations.length === 0 ? (
                    <p className="text-xs text-slate-500">Standart kullanım dışında ek işlem gerekmiyor.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs text-slate-700 list-disc pl-4">
                      {result.securityAssessment.recommendations.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </section>
          );
        })()}

        {/* Grounded Q&A */}
        {selectedFile && (selectedInlineMode || result) && (
          <section className="bg-white border border-slate-200 rounded-xl p-6">
            <h3 className="text-sm font-semibold text-slate-900">
              Dosya Üzerinden Soru Sor
            </h3>
            <p className="text-xs text-slate-500 mt-1">
              {selectedInlineMode
                ? `Yüklediğiniz “${selectedFile.name}” belgesindeki verilere dayanarak doğrudan soru sorabilirsiniz.`
                : `“${selectedFile.name}” için çıkarılan güvenlik ve statik analiz raporu hakkında soru sorabilirsiniz.`}
            </p>

            {qaMessages.length > 0 && (
              <div className="mt-4 space-y-3 border-t border-slate-100 pt-4">
                {qaMessages.map((msg, idx) => (
                  <div
                    key={idx}
                    className={`rounded-lg px-4 py-3 text-sm ${
                      msg.role === 'user'
                        ? 'bg-slate-900 text-white ml-8'
                        : 'bg-slate-50 border border-slate-200 text-slate-800 mr-8'
                    }`}
                  >
                    <p className="whitespace-pre-wrap leading-relaxed">{msg.text}</p>
                  </div>
                ))}
              </div>
            )}

            <form onSubmit={handleAsk} className="mt-4 flex items-center gap-3">
              <label htmlFor="doc-qa-input" className="sr-only">
                Dosya hakkında sorunuz
              </label>
              <input
                id="doc-qa-input"
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder={
                  selectedInlineMode
                    ? 'Örn. Toplam fatura tutarı ve son ödeme tarihi nedir?'
                    : 'Örn. Bu dosya neden yüksek riskli olarak işaretlendi?'
                }
                className="flex-1 px-3.5 py-2.5 text-sm bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-600/25 focus:border-blue-600"
              />
              <button
                type="submit"
                disabled={!question.trim() || isAsking}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                <Send className="w-4 h-4" />
                {isAsking ? 'Yanıtlanıyor...' : 'Sor'}
              </button>
            </form>
          </section>
        )}
      </div>

      {/* Analysis history */}
      <aside className="xl:col-span-4 bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            İnceleme Geçmişi ({history.length})
          </h3>
        </div>

        {history.length === 0 ? (
          <div className="p-8 text-center">
            <FileText className="w-6 h-6 text-slate-300 mx-auto mb-2" />
            <p className="text-xs text-slate-500">
              Analiz ettiğiniz dosyaların güvenlik özetleri burada saklanır.
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-slate-200">
            {history.map((item) => {
              const meta = riskMeta(item.riskLevel);
              return (
                <li key={item.id} className="px-5 py-4 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <p className="text-sm font-medium text-slate-900 truncate" title={item.fileName}>
                      {item.fileName}
                    </p>
                    {item.id && (
                      <button
                        type="button"
                        onClick={() => onDeleteHistoryItem(item.id!)}
                        aria-label={`Kaydı sil: ${item.fileName}`}
                        className="p-1 text-slate-400 hover:text-red-600 cursor-pointer shrink-0"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                  <div className={`flex items-center gap-1.5 text-xs font-medium ${meta.className}`}>
                    <meta.Icon className="w-3.5 h-3.5 shrink-0" />
                    <span>{meta.label}</span>
                    <span aria-hidden="true" className="text-slate-300">·</span>
                    <span className="font-mono text-slate-600 tabular-nums">Risk {item.riskScore}</span>
                  </div>
                  <p className="text-xs text-slate-600 line-clamp-2 leading-relaxed">{item.verdict}</p>
                  <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                    {formatBytes(item.fileSizeBytes)} · {formatDate(item.createdAt)}
                  </p>
                </li>
              );
            })}
          </ul>
        )}
      </aside>
    </div>
  );
}
