(() => {
  "use strict";
  const GRAPH_NODE_TYPE = window.MapInBootFlow.nodeTypes;
  const GRAPH_EDGE_TYPE = window.MapInBootFlow.edgeTypes;

  const SVG_NS = window.MapInBootFlow.svgNamespace;
  const NODE_WIDTH = 260;
  const NODE_HEIGHT = 120;
  const MIN_ZOOM = 0.2;
  const MAX_ZOOM = 2.5;
  const DEFAULT_CANVAS = { width: 960, height: 540 };
  const INTERACTIVE_CONTROL_TAGS = new Set(["button", "input", "label", "select", "summary", "textarea"]);
  const INTERACTIVE_CONTROL_ROLES = new Set([
    "button", "checkbox", "combobox", "gridcell", "link", "listbox", "menuitem",
    "menuitemcheckbox", "menuitemradio", "option", "radio", "scrollbar", "searchbox",
    "slider", "spinbutton", "switch", "tab", "textbox", "treeitem"
  ]);
  const INTERACTIVE_TARGET_CLASSES = new Set([
    "graph-node", "graph-edge", "finding-marker", "graph-finding-section",
    "graph-finding-section-title-target", "graph-projection-node", "graph-minimap", "map-toolbar",
    "request-flow-controls"
  ]);

  function finite(value, fallback) {
    return typeof value === "number" && Number.isFinite(value) ? value : fallback;
  }

  function clamp(value, minimum, maximum) {
    return Math.min(maximum, Math.max(minimum, value));
  }

  function graphBounds(nodes, positions, fallback) {
    // 표시 Node Bounds의 합집합으로 Graph 좌표계 범위 계산
    const values = (nodes || [])
      .map((node) => ({ node, position: positions && positions[node.id] || node.position }))
      .filter(({ position }) => position && finite(position.x, null) !== null && finite(position.y, null) !== null);
    if (values.length === 0) return fallback || { x: 0, y: 0, width: 640, height: 360 };
    const first = values[0];
    let left = first.position.x;
    let top = first.position.y;
    let right = first.position.x + finite(first.position.width, finite(first.node.width, NODE_WIDTH));
    let bottom = first.position.y + finite(first.position.height, finite(first.node.height, NODE_HEIGHT));
    values.slice(1).forEach(({ node, position }) => {
      left = Math.min(left, position.x);
      top = Math.min(top, position.y);
      right = Math.max(right, position.x + finite(position.width, finite(node.width, NODE_WIDTH)));
      bottom = Math.max(bottom, position.y + finite(position.height, finite(node.height, NODE_HEIGHT)));
    });
    return { x: left, y: top, width: Math.max(NODE_WIDTH, right - left), height: Math.max(NODE_HEIGHT, bottom - top) };
  }

  function positionBounds(positions, fallback) {
    const values = Object.values(positions || {})
      .filter((position) => position && finite(position.x, null) !== null && finite(position.y, null) !== null);
    if (values.length === 0) return fallback || { x: 0, y: 0, width: 640, height: 360 };
    let left = values[0].x;
    let top = values[0].y;
    let right = values[0].x + finite(values[0].width, NODE_WIDTH);
    let bottom = values[0].y + finite(values[0].height, NODE_HEIGHT);
    values.slice(1).forEach((position) => {
      left = Math.min(left, position.x);
      top = Math.min(top, position.y);
      right = Math.max(right, position.x + finite(position.width, NODE_WIDTH));
      bottom = Math.max(bottom, position.y + finite(position.height, NODE_HEIGHT));
    });
    return { x: left, y: top, width: Math.max(NODE_WIDTH, right - left), height: Math.max(NODE_HEIGHT, bottom - top) };
  }

  function normalizedBounds(bounds, fallback) {
    if (!bounds) return fallback;
    return {
      x: finite(bounds.x, 0),
      y: finite(bounds.y, 0),
      width: Math.max(1, finite(bounds.width, fallback.width)),
      height: Math.max(1, finite(bounds.height, fallback.height))
    };
  }

  function canvasSize(svg) {
    const rect = svg && typeof svg.getBoundingClientRect === "function" ? svg.getBoundingClientRect() : null;
    const clientWidth = finite(svg && svg.clientWidth, 0);
    const clientHeight = finite(svg && svg.clientHeight, 0);
    const rectWidth = finite(rect && rect.width, DEFAULT_CANVAS.width);
    const rectHeight = finite(rect && rect.height, DEFAULT_CANVAS.height);
    return {
      width: Math.max(1, clientWidth > 0 ? clientWidth : rectWidth > 0 ? rectWidth : DEFAULT_CANVAS.width),
      height: Math.max(1, clientHeight > 0 ? clientHeight : rectHeight > 0 ? rectHeight : DEFAULT_CANVAS.height)
    };
  }

  function create(options) {
    // SVG Canvas와 Graph 좌표 변환, Mini Map 및 포인터 이동 상태를 한 Controller에서 관리
    const svg = options.svg;
    const viewport = options.viewport;
    const surface = options.surface || svg;
    const minimap = options.minimap;
    const minimapSvg = options.minimapSvg;
    const minimapNodes = options.minimapNodes;
    const minimapViewport = options.minimapViewport;
    const state = {
      zoom: 1,
      panX: 0,
      panY: 0,
      canvasWidth: DEFAULT_CANVAS.width,
      canvasHeight: DEFAULT_CANVAS.height,
      graph: null,
      positions: {},
      presentationNodes: [],
      graphBounds: null,
      visibleBounds: null,
      dragging: false,
      locked: false,
      minimapVisible: true
    };
    let pointer = null;
    let minimapGraph = null;
    let minimapPositions = null;
    let minimapPresentationNodes = null;
    let pendingFrame = null;

    function currentPoint(event) {
      const rect = svg && typeof svg.getBoundingClientRect === "function"
        ? svg.getBoundingClientRect()
        : { left: 0, top: 0 };
      return {
        x: finite(event && event.clientX, finite(event && event.offsetX, 0)) - finite(rect.left, 0),
        y: finite(event && event.clientY, finite(event && event.offsetY, 0)) - finite(rect.top, 0)
      };
    }

    function interactiveControl(element) {
      if (!element || typeof element.getAttribute !== "function") return false;
      const tagName = typeof element.tagName === "string" ? element.tagName.toLowerCase() : "";
      if (INTERACTIVE_CONTROL_TAGS.has(tagName)
        || (tagName === "a" && element.getAttribute("href") !== null)
        || INTERACTIVE_CONTROL_ROLES.has(element.getAttribute("role"))) return true;

      const editable = element.getAttribute("contenteditable");
      if (element.isContentEditable || editable === "" || editable === "true" || editable === "plaintext-only") return true;
      return typeof element.hasAttribute === "function"
        && element.hasAttribute("tabindex")
        && element.getAttribute("tabindex") !== "-1";
    }

    function nodeTarget(target) {
      if (!target) return false;
      if (typeof target.closest === "function"
        && (target.closest(".graph-node") || target.closest(".graph-edge") || target.closest(".finding-marker")
          || target.closest(".graph-finding-section") || target.closest(".graph-finding-section-title-target")
          || target.closest(".graph-projection-node") || target.closest(".graph-minimap")
          || target.closest(".request-flow-controls")
          || target.closest(".map-toolbar"))) return true;
      let current = target;
      while (current) {
        if (interactiveControl(current)) return true;
        const className = typeof current.getAttribute === "function" ? current.getAttribute("class") : "";
        if (typeof className === "string" && className.split(/\s+/).some((name) => INTERACTIVE_TARGET_CLASSES.has(name))) return true;
        current = current.parentNode;
      }
      return false;
    }

    function updateMiniMap() {
      if (!minimap || !minimapSvg || !minimapNodes || !minimapViewport
        || !state.graph || state.graph.nodes.length === 0 || !state.minimapVisible) {
        if (minimap) minimap.hidden = true;
        minimapGraph = null;
        minimapPositions = null;
        minimapPresentationNodes = null;
        return;
      }
      const presentationNodes = state.presentationNodes.length > 0 ? state.presentationNodes : state.graph.nodes;
      const bounds = state.graphBounds || graphBounds(presentationNodes, state.positions);
      minimap.hidden = false;
      minimapSvg.setAttribute("viewBox", `${bounds.x} ${bounds.y} ${bounds.width} ${bounds.height}`);
      if (state.graph !== minimapGraph || state.positions !== minimapPositions
        || state.presentationNodes !== minimapPresentationNodes) {
        minimapNodes.replaceChildren();
        presentationNodes.forEach((node) => {
          const position = node.position || state.positions[node.id];
          if (!position) return;
          const rect = document.createElementNS(SVG_NS, "rect");
          rect.setAttribute("class", "graph-minimap-node");
          rect.setAttribute("data-node-id", node.id);
          rect.setAttribute("data-node-kind", node.kind || "actual");
          rect.setAttribute("x", String(position.x));
          rect.setAttribute("y", String(position.y));
          rect.setAttribute("width", String(finite(position.width, finite(node.width, NODE_WIDTH))));
          rect.setAttribute("height", String(finite(position.height, finite(node.height, NODE_HEIGHT))));
          rect.setAttribute("rx", "4");
          rect.setAttribute("fill", node.kind === "education"
            ? "#72ad83" : node.kind === "controller-group" ? "#c4b5fd" : "#4ade80");
          minimapNodes.appendChild(rect);
        });
        minimapGraph = state.graph;
        minimapPositions = state.positions;
        minimapPresentationNodes = state.presentationNodes;
      }
      minimapViewport.setAttribute("x", String(-state.panX / state.zoom));
      minimapViewport.setAttribute("y", String(-state.panY / state.zoom));
      minimapViewport.setAttribute("width", String(state.canvasWidth / state.zoom));
      minimapViewport.setAttribute("height", String(state.canvasHeight / state.zoom));
    }

    function apply() {
      if (pendingFrame !== null && typeof window.cancelAnimationFrame === "function") {
        window.cancelAnimationFrame(pendingFrame);
        pendingFrame = null;
      }
      // Viewport 크기와 변환을 함께 갱신해 Mini Map의 가시 범위 계산과 동기화
      const size = canvasSize(svg);
      state.canvasWidth = size.width;
      state.canvasHeight = size.height;
      svg.setAttribute("viewBox", `0 0 ${size.width} ${size.height}`);
      viewport.setAttribute("transform", `translate(${state.panX} ${state.panY}) scale(${state.zoom})`);
      svg.setAttribute("data-zoom", String(state.zoom));
      svg.setAttribute("data-pan-x", String(state.panX));
      svg.setAttribute("data-pan-y", String(state.panY));
      updateMiniMap();
      return state;
    }

    function scheduleApply() {
      if (typeof window.requestAnimationFrame !== "function") return apply();
      if (pendingFrame === null) pendingFrame = window.requestAnimationFrame(() => {
        pendingFrame = null;
        apply();
      });
      return state;
    }

    function setGraph(graph, positions, bounds, fitPositions, presentationNodes) {
      // 전체 Graph Bounds와 현재 Fit 대상 Bounds를 분리해 필터·투영 화면의 이동 범위 보존
      state.graph = graph || null;
      state.positions = positions || {};
      state.presentationNodes = Array.isArray(presentationNodes)
        ? presentationNodes
        : state.graph ? state.graph.nodes : [];
      state.graphBounds = state.graph
        ? normalizedBounds(bounds, graphBounds(state.presentationNodes, state.positions))
        : null;
      state.visibleBounds = state.graph
        ? positionBounds(fitPositions || state.positions, graphBounds(state.graph.nodes, state.positions, state.graphBounds))
        : null;
      return apply();
    }

    function zoomAt(nextZoom, x, y, deferred = false) {
      if (state.locked) return state;
      const pointX = finite(x, state.canvasWidth / 2);
      const pointY = finite(y, state.canvasHeight / 2);
      const fitZoom = state.visibleBounds ? Math.min(
        Math.max(1, state.canvasWidth - 64) / state.visibleBounds.width,
        Math.max(1, state.canvasHeight - 64) / state.visibleBounds.height
      ) : MIN_ZOOM;
      const clamped = clamp(finite(nextZoom, state.zoom), Math.min(MIN_ZOOM, fitZoom), MAX_ZOOM);
      // 마우스·화면 중심의 Graph 좌표를 고정해 확대·축소 중 기준점 이동 방지
      const graphX = (pointX - state.panX) / state.zoom;
      const graphY = (pointY - state.panY) / state.zoom;
      state.zoom = clamped;
      state.panX = pointX - graphX * state.zoom;
      state.panY = pointY - graphY * state.zoom;
      return deferred ? scheduleApply() : apply();
    }

    function zoomBy(factor, x, y, deferred = false) {
      return zoomAt(state.zoom * factor, x, y, deferred);
    }

    function fit(options = {}) {
      if (state.locked && !options.allowLocked) return state;
      if (!state.visibleBounds) return apply();
      // Canvas 여백을 유지하면서 현재 가시 Bounds만 화면에 맞춤
      const padding = 32;
      const availableWidth = Math.max(1, state.canvasWidth - padding * 2);
      const availableHeight = Math.max(1, state.canvasHeight - padding * 2);
      state.zoom = Math.min(MAX_ZOOM, Math.min(
        availableWidth / state.visibleBounds.width,
        availableHeight / state.visibleBounds.height
      ));
      const scaledWidth = state.visibleBounds.width * state.zoom;
      const scaledHeight = state.visibleBounds.height * state.zoom;
      state.panX = scaledWidth > availableWidth
        ? padding - state.visibleBounds.x * state.zoom
        : (state.canvasWidth - scaledWidth) / 2 - state.visibleBounds.x * state.zoom;
      state.panY = scaledHeight > availableHeight
        ? padding - state.visibleBounds.y * state.zoom
        : (state.canvasHeight - scaledHeight) / 2 - state.visibleBounds.y * state.zoom;
      return apply();
    }

    function reset() {
      if (state.locked) return state;
      state.zoom = 1;
      state.panX = 0;
      state.panY = 0;
      return apply();
    }

    function setMiniMapVisible(visible) {
      state.minimapVisible = Boolean(visible);
      return apply();
    }

    function panBy(deltaX, deltaY, deferred = false) {
      if (state.locked) return state;
      state.panX += finite(deltaX, 0);
      state.panY += finite(deltaY, 0);
      return deferred ? scheduleApply() : apply();
    }

    function focusNode(nodeId) {
      if (state.locked) return state;
      const position = state.positions[nodeId];
      if (!position) return apply();
      state.panX = state.canvasWidth / 2 - (position.x + NODE_WIDTH / 2) * state.zoom;
      state.panY = state.canvasHeight / 2 - (position.y + NODE_HEIGHT / 2) * state.zoom;
      return apply();
    }

    function syncLockControls() {
      const pressed = String(state.locked);
      if (options.lockToggle) {
        options.lockToggle.setAttribute("aria-pressed", pressed);
        options.lockToggle.setAttribute("data-locked", pressed);
        options.lockToggle.setAttribute("aria-label", state.locked
          ? "화면 고정 해제" : "화면 이동과 확대·축소 고정");
        options.lockToggle.setAttribute("data-tooltip", state.locked
          ? "화면 고정 해제" : "화면 이동과 확대·축소 고정");
      }
      [options.zoomIn, options.zoomOut, options.fit, options.reset].filter(Boolean).forEach((control) => {
        control.setAttribute("aria-disabled", pressed);
      });
      if (surface) surface.setAttribute("data-navigation-locked", pressed);
    }

    function cancelPan() {
      const pointerId = pointer ? pointer.pointerId : undefined;
      pointer = null;
      state.dragging = false;
      if (pointerId !== undefined && pointerId !== null && typeof surface.releasePointerCapture === "function") {
        surface.releasePointerCapture(pointerId);
      }
    }

    function setLocked(locked) {
      state.locked = Boolean(locked);
      if (state.locked) cancelPan();
      syncLockControls();
      return state.locked;
    }

    surface.addEventListener("pointerdown", (event) => {
      // Node·Edge·도구 조작은 선택·클릭에 맡기고 빈 Canvas 입력만 Pan으로 사용
      if (nodeTarget(event.target)) return;
      if (state.locked) {
        if (typeof event.preventDefault === "function") event.preventDefault();
        return;
      }
      const point = currentPoint(event);
      pointer = { x: point.x, y: point.y, pointerId: event.pointerId };
      state.dragging = true;
      if (typeof surface.setPointerCapture === "function" && event.pointerId !== undefined) {
        surface.setPointerCapture(event.pointerId);
      }
      if (typeof event.preventDefault === "function") event.preventDefault();
    });
    surface.addEventListener("pointermove", (event) => {
      if (state.locked) return;
      if (!pointer) return;
      const point = currentPoint(event);
      panBy(point.x - pointer.x, point.y - pointer.y, true);
      pointer.x = point.x;
      pointer.y = point.y;
      if (typeof event.preventDefault === "function") event.preventDefault();
    });
    const finishPan = (event) => {
      const pointerId = pointer && pointer.pointerId !== undefined
        ? pointer.pointerId : event && event.pointerId;
      pointer = null;
      state.dragging = false;
      if (typeof surface.releasePointerCapture === "function" && pointerId !== undefined) {
        surface.releasePointerCapture(pointerId);
      }
    };
    surface.addEventListener("pointerup", finishPan);
    surface.addEventListener("pointercancel", finishPan);
    svg.addEventListener("wheel", (event) => {
      if (typeof event.preventDefault === "function") event.preventDefault();
      if (state.locked) return;
      const point = currentPoint(event);
      zoomBy(event.deltaY < 0 ? 1.15 : 1 / 1.15, point.x, point.y, true);
    }, { passive: false });
    if (options.zoomIn) options.zoomIn.addEventListener("click", () => zoomBy(1.2));
    if (options.zoomOut) options.zoomOut.addEventListener("click", () => zoomBy(1 / 1.2));
    if (options.fit) options.fit.addEventListener("click", fit);
    if (options.reset) options.reset.addEventListener("click", reset);
    if (options.lockToggle) options.lockToggle.addEventListener("click", () => setLocked(!state.locked));
    if (typeof window.addEventListener === "function") window.addEventListener("resize", apply);
    const ResizeObserverConstructor = typeof window !== "undefined" ? window.ResizeObserver : null;
    if (typeof ResizeObserverConstructor === "function" && surface) {
      const resizeObserver = new ResizeObserverConstructor(() => apply());
      resizeObserver.observe(surface);
    }

    syncLockControls();
    return {
      state,
      setGraph,
      apply,
      fit,
      reset,
      setLocked,
      setMiniMapVisible,
      panBy,
      focusNode,
      zoomAt,
      zoomBy
    };
  }

  window.MapInBootNavigation = {
    minZoom: MIN_ZOOM,
    maxZoom: MAX_ZOOM,
    boundsFor: graphBounds,
    create
  };
})();
