<script lang="ts" module>
  /**
   * Self-contained inline SVG icon set (AGENTS.md §8.2): hand-authored
   * 24×24 stroke paths, zero external font/icon CDN downloads. Only the
   * icons the app actually uses belong here; when Prompt 05/06/07 add a
   * glyph, add its path to this record (keep the set lean — target
   * <5 KB gzipped for the whole component).
   */
  export const ICON_PATHS = {
    chats: 'M5 4h14v12H9l-4 4z',
    phone: 'M6 3h3l1.5 4.5-2 2a13 13 0 0 0 6 6l2-2L21 15v3a2 2 0 0 1-2 2A17 17 0 0 1 4 5a2 2 0 0 1 2-2z',
    lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5zM12 14.5v2.5',
    search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20.5 20.5L16 16',
    compose: 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z',
    'chevron-left': 'M14.5 5L8 12l6.5 7',
    'chevron-right': 'M9.5 5L16 12l-6.5 7',
    'chevron-down': 'M5 9.5L12 16l7-6.5',
    send: 'M21 3L10.5 13.5M21 3l-6.5 18-4-7.5L3 9.5z',
    check: 'M4 12.5l5 5L20 6.5',
    'check-double': 'M2.5 13L7 17.5L15.5 8M11.5 16.5L13 18L21.5 9.5',
    clock: 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 8v4.5l3 2',
    shield: 'M12 3l7 2.5V11c0 4.8-3 8.2-7 10-4-1.8-7-5.2-7-10V5.5z',
    'shield-check': 'M12 3l7 2.5V11c0 4.8-3 8.2-7 10-4-1.8-7-5.2-7-10V5.5zM9.2 11.6l2 2 4-4.2',
    plus: 'M12 5v14M5 12h14',
    x: 'M6 6l12 12M18 6L6 18',
    'more-vertical': 'M12 6h.01M12 12h.01M12 18h.01',
    paperclip:
      'M18.5 8.5l-7.7 7.7a4.2 4.2 0 0 1-6-6L13.5 1.5a2.8 2.8 0 0 1 4 4l-8.6 8.6a1.4 1.4 0 0 1-2-2L15 4',
    image: 'M4 5h16v14H4zM4 16l5-5 3.5 3.5L17 10l3 3',
    file: 'M6 3h8l4 4v14H6zM14 3v4h4',
    mic: 'M12 3a3 3 0 0 1 3 3v5a3 3 0 0 1-6 0V6a3 3 0 0 1 3-3zM5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21M8.5 21h7',
    play: 'M8 5l11 7-11 7z',
    pause: 'M9 5v14M15 5v14',
    download: 'M12 4v11M7 11l5 5 5-5M4 20h16',
    upload: 'M12 15V4M7 8l5-4 5 4M4 20h16',
    settings:
      'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.2 5.2l2.1 2.1M16.7 16.7l2.1 2.1M18.8 5.2l-2.1 2.1M7.3 16.7l-2.1 2.1',
    'user-plus':
      'M11 5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM4 20c1-3.5 3.8-5 7-5 1.8 0 3.4.5 4.7 1.5M18.5 17.5v5M16 20h5',
    users:
      'M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM3 20c.8-3.2 3-5 6-5s5.2 1.8 6 5M16 4.6a3.5 3.5 0 0 1 0 6.8M17.5 15.3c1.9.7 3.1 2.2 3.7 4.7',
    qr: 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h3v3h-3zM20 14h.01M14 20h.01M20 20h.01M17.5 17.5h.01',
    copy: 'M9 9h11v11H9zM5 15H4V4h11v1',
    trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6',
    video: 'M3 7.5h11a1 1 0 0 1 1 1v7a1 1 0 0 1-1 1H3zM15 11l6-3.5v9L15 13',
    camera: 'M4 8h3l1.5-2.5h7L17 8h3v11H4zM12 10a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z',
    eye: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z',
    bell: 'M6 16v-5a6 6 0 0 1 12 0v5l1.5 3h-15zM10 20a2.2 2.2 0 0 0 4 0',
    volume: 'M4 9v6h4l5 4V5L8 9zM16 9a4.5 4.5 0 0 1 0 6M18.5 6.5a8 8 0 0 1 0 11',
    flip: 'M4 8a8 8 0 0 1 14-3l2 2M20 2v5h-5M20 16a8 8 0 0 1-14 3l-2-2M4 22v-5h5',
    smile:
      'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM9 14.5c.8 1.2 1.8 1.8 3 1.8s2.2-.6 3-1.8M9 9.5h.01M15 9.5h.01',
    info: 'M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 11v5M12 8h.01',
    alert: 'M12 3.5L22 20H2zM12 10v4M12 17h.01',
    share: 'M12 3v10M8.5 6L12 2.8 15.5 6M5 12v8h14v-8M12 13v8',
    panel: 'M4 4h16v16H4zM14.5 4v16M17.8 12h.01',
    sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5 5l1.4 1.4M17.6 17.6L19 19M19 5l-1.4 1.4M6.4 17.6L5 19',
    moon: 'M20 13.5A8.5 8.5 0 1 1 10.5 4a6.8 6.8 0 0 0 9.5 9.5z',
    key: 'M8 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM10.8 11.2L20 2M16 6l3 3M13.5 8.5l2 2',
    laptop: 'M4 5h16v11H4zM2 19h20M12 16v3',
    smartphone: 'M7 2h10v20H7zM11 18.5h2',
    reply: 'M9 5L4 10l5 5M4 10h10a6 6 0 0 1 6 6v3',
  } as const;

  export type IconName = keyof typeof ICON_PATHS;
  export const ICON_NAMES = Object.keys(ICON_PATHS) as IconName[];
</script>

<script lang="ts">
  interface Props {
    name: IconName;
    size?: number;
    strokeWidth?: number;
    filled?: boolean;
    class?: string;
  }

  let { name, size = 20, strokeWidth = 1.8, filled = false, class: className = '' }: Props = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill={filled ? 'currentColor' : 'none'}
  stroke="currentColor"
  stroke-width={strokeWidth}
  stroke-linecap="round"
  stroke-linejoin="round"
  class={className}
  aria-hidden="true"
  focusable="false"
>
  <path d={ICON_PATHS[name]} />
</svg>
