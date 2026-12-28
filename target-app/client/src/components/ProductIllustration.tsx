import { useState } from 'react';

interface ProductVisualProps {
  src?: string | null;
  alt: string;
  sku?: string;
  categorySlug?: string;
  className?: string;
  priority?: boolean;
  width?: number;
  height?: number;
}

function HardwareArtwork({ sku, categorySlug }: { sku?: string; categorySlug?: string }) {
  const key = (sku || categorySlug || '').toLowerCase();

  // Microcontroller PCB board artwork
  if (key.includes('mcu') || key.includes('vi-dieu-khien') || key.includes('esp') || key.includes('ard')) {
    const isEsp = key.includes('esp');
    return (
      <svg
        viewBox="0 0 320 240"
        className="w-full h-full"
        role="img"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={isEsp ? 'pcb-esp' : 'pcb-ard'} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor={isEsp ? '#1E293B' : '#065F46'} />
            <stop offset="100%" stopColor={isEsp ? '#0F172A' : '#047857'} />
          </linearGradient>
        </defs>
        <rect width="320" height="240" fill="#F1F5F9" />
        <g stroke="#CBD5E1" strokeWidth="1" opacity="0.6">
          <path d="M0 40h320M0 80h320M0 120h320M0 160h320M0 200h320" />
          <path d="M40 0v240M80 0v240M120 0v240M160 0v240M200 0v240M240 0v240M280 0v240" />
        </g>
        <rect x="46" y="42" width="228" height="156" rx="14" fill={`url(#${isEsp ? 'pcb-esp' : 'pcb-ard'})`} stroke="#0F172A" strokeWidth="2.5" />
        {/* USB port */}
        <rect x="34" y="96" width="28" height="48" rx="4" fill="#CBD5E1" stroke="#334155" strokeWidth="2" />
        {/* Main SoC / MCU */}
        <rect x="122" y="84" width="76" height="72" rx="8" fill="#0F172A" stroke="#94A3B8" strokeWidth="2" />
        <rect x="136" y="98" width="48" height="44" rx="4" fill="#1E293B" stroke="#10B981" strokeWidth="1.5" />
        {/* Header pins */}
        {Array.from({ length: 10 }).map((_, idx) => (
          <g key={idx}>
            <circle cx={78 + idx * 18} cy="58" r="4" fill="#FBBF24" stroke="#0F172A" strokeWidth="1.2" />
            <circle cx={78 + idx * 18} cy="182" r="4" fill="#FBBF24" stroke="#0F172A" strokeWidth="1.2" />
          </g>
        ))}
        {/* WiFi antenna trace */}
        <path d="M222 86h28v10h-20v10h20v10h-20v10h28" fill="none" stroke="#FBBF24" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx="248" cy="154" r="5" fill="#10B981" />
        <text x="160" y="124" textAnchor="middle" fill="#E2E8F0" fontSize="11" fontFamily="monospace" fontWeight="700">
          {isEsp ? 'ESP32' : 'RA4M1'}
        </text>
      </svg>
    );
  }

  // Sensor artwork
  if (key.includes('sen') || key.includes('cam-bien') || key.includes('dht') || key.includes('sr04')) {
    const isUltrasonic = key.includes('sr04') || key.includes('uc');
    return (
      <svg viewBox="0 0 320 240" className="w-full h-full" role="img" aria-hidden="true">
        <rect width="320" height="240" fill="#F0FDF4" />
        <rect x="52" y="54" width="216" height="122" rx="14" fill="#0EA5E9" fillOpacity="0.14" stroke="#0284C7" strokeWidth="2.5" />
        {isUltrasonic ? (
          <>
            <circle cx="114" cy="115" r="36" fill="#E2E8F0" stroke="#334155" strokeWidth="3" />
            <circle cx="114" cy="115" r="24" fill="#1E293B" />
            <circle cx="114" cy="115" r="10" fill="#94A3B8" />
            <circle cx="206" cy="115" r="36" fill="#E2E8F0" stroke="#334155" strokeWidth="3" />
            <circle cx="206" cy="115" r="24" fill="#1E293B" />
            <circle cx="206" cy="115" r="10" fill="#94A3B8" />
          </>
        ) : (
          <>
            <rect x="108" y="64" width="104" height="104" rx="10" fill="#FFFFFF" stroke="#0F172A" strokeWidth="2.5" />
            <g stroke="#CBD5E1" strokeWidth="2">
              <path d="M124 84h72M124 100h72M124 116h72M124 132h72M124 148h72" />
              <path d="M140 76v80M160 76v80M180 76v80" />
            </g>
          </>
        )}
        {/* 4 pins */}
        {[128, 149, 171, 192].map((x) => (
          <rect key={x} x={x - 3} y="176" width="6" height="28" rx="2" fill="#94A3B8" stroke="#334155" strokeWidth="1.2" />
        ))}
      </svg>
    );
  }

  // Power / Relay module artwork
  return (
    <svg viewBox="0 0 320 240" className="w-full h-full" role="img" aria-hidden="true">
      <rect width="320" height="240" fill="#F8FAFC" />
      <rect x="44" y="48" width="232" height="144" rx="14" fill="#1D4ED8" fillOpacity="0.12" stroke="#1E40AF" strokeWidth="2.5" />
      <rect x="68" y="76" width="46" height="88" rx="6" fill="#2563EB" stroke="#0F172A" strokeWidth="2" />
      <rect x="126" y="76" width="46" height="88" rx="6" fill="#2563EB" stroke="#0F172A" strokeWidth="2" />
      <circle cx="218" cy="108" r="26" fill="#0F172A" stroke="#64748B" strokeWidth="2.5" />
      <circle cx="218" cy="108" r="14" fill="#F59E0B" />
      <rect x="192" y="148" width="52" height="22" rx="4" fill="#10B981" stroke="#065F46" strokeWidth="1.5" />
      <circle cx="204" cy="159" r="3.5" fill="#FFFFFF" />
      <circle cx="218" cy="159" r="3.5" fill="#FFFFFF" />
      <circle cx="232" cy="159" r="3.5" fill="#FFFFFF" />
    </svg>
  );
}

export function ProductVisual({
  src,
  alt,
  sku,
  categorySlug,
  className = '',
  priority = false,
  width = 400,
  height = 300,
}: ProductVisualProps) {
  const [failed, setFailed] = useState(!src);

  if (failed || !src) {
    return (
      <div className={`w-full h-full flex items-center justify-center bg-slate-100 ${className}`}>
        <HardwareArtwork sku={sku} categorySlug={categorySlug} />
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      width={width}
      height={height}
      loading={priority ? 'eager' : 'lazy'}
      fetchPriority={priority ? 'high' : 'auto'}
      onError={() => setFailed(true)}
      className={`w-full h-full object-cover ${className}`}
    />
  );
}
