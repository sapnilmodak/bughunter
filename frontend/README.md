# ANAVESHAK Frontend

Futuristic, professional UI for the ANAVESHAK security scanning platform built with Next.js 14+, Three.js, WebGL, and modern design patterns.

## Features

- 🎨 Futuristic glassmorphism design with neon effects
- 🎮 3D visualizations with Three.js
- 📊 WebGL-powered charts and graphs
- 🔄 Real-time updates via WebSocket
- 📱 Fully responsive design
- ♿ Accessible and keyboard navigable
- ⚡ Performance optimized

## Tech Stack

- **Framework**: Next.js 14+ (App Router)
- **Language**: TypeScript
- **Styling**: Tailwind CSS
- **3D Graphics**: Three.js + React Three Fiber
- **State Management**: Zustand
- **Forms**: React Hook Form + Zod
- **Charts**: Recharts + Custom WebGL
- **Animations**: Framer Motion + GSAP

## Getting Started

### Prerequisites

- Node.js 20+
- npm or yarn

### Installation

```bash
# Install dependencies
npm install

# Copy environment variables
cp .env.local.example .env.local

# Update .env.local with your API URL
NEXT_PUBLIC_API_URL=http://localhost:8000
NEXT_PUBLIC_WS_URL=ws://localhost:8000
```

### Development

```bash
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

### Build

```bash
npm run build
npm start
```

### Docker

```bash
docker build -t anaveshak-frontend .
docker run -p 3000:3000 anaveshak-frontend
```

## Project Structure

```
frontend/
├── app/                    # Next.js App Router pages
├── components/             # React components
│   ├── ui/                # Base UI components
│   ├── charts/            # Chart components
│   ├── visualizations/    # 3D visualizations
│   ├── layout/            # Layout components
│   └── features/          # Feature-specific components
├── lib/                    # Utilities and helpers
│   ├── api/              # API client
│   ├── hooks/            # Custom hooks
│   ├── store/            # Zustand stores
│   ├── utils/            # Utility functions
│   └── three/            # Three.js utilities
├── types/                 # TypeScript types
└── public/               # Static assets
```

## License

Proprietary - ANAVESHAK Platform

