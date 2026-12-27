import React from 'react';

/** ProxyPicker 8.0 钴蓝几何徽标（按 T81 设计，绝不使用绿色） */
export const BrandLogo: React.FC<{ size?: number }> = ({ size = 32 }) => (
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width={size} height={size} aria-hidden="true">
    <rect width="48" height="48" rx="13" fill="#1858DA" />
    <g fill="none" strokeLinecap="round" strokeLinejoin="round">
      <path d="M14 36V17a5 5 0 0 1 5-5h9a8 8 0 1 1 0 16H14" stroke="#FFFFFF" strokeWidth="5" />
      <path d="M14 29l9-9h3" stroke="#B7D3FF" strokeWidth="3.5" />
    </g>
    <circle cx="26" cy="20" r="3.2" fill="#B7D3FF" />
  </svg>
);
