import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { App, HistoryWindow } from './App'
import './styles.css'
createRoot(document.getElementById('root')!).render(<StrictMode>{getCurrentWindow().label === 'historico' ? <HistoryWindow /> : <App />}</StrictMode>)
