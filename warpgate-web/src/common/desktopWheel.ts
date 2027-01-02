// Browser wheel events -> wheel rotation for the web desktop viewer

// Rotation units in one notch of a classic wheel. Must match the server's
// `WHEEL_UNITS_PER_NOTCH`
const UNITS_PER_NOTCH = 120
// Pixels that one notch scrolls on a Windows target. Chrome on Windows reports the same
// number per notch. Other platforms differ
const PIXELS_PER_NOTCH = 100
// A notch scrolls three lines by default
const LINES_PER_NOTCH = 3
// Browsers derive `wheelDelta` from the pixels at this ratio for touchpads
const TOUCHPAD_WHEEL_DELTA_PER_PIXEL = 3

// Not in the DOM typings. Counts 120 per notch and grows up and left
interface LegacyWheelDeltas {
    wheelDeltaX?: number
    wheelDeltaY?: number
}

export interface WheelRotation {
    vertical: boolean
    // Positive is up or right
    rotation: number
}

// The delta of one notch, in the unit that `deltaMode` selects
function deltaPerNotch(e: WheelEvent): number {
    switch (e.deltaMode) {
        case WheelEvent.DOM_DELTA_LINE:
            return LINES_PER_NOTCH
        case WheelEvent.DOM_DELTA_PAGE:
            return PIXELS_PER_NOTCH / window.innerHeight
        default:
            return PIXELS_PER_NOTCH
    }
}

// Rotation that a browser event reports on one axis. Both deltas are positive up or right
function toRotation(
    e: WheelEvent,
    delta: number,
    perNotch: number,
    wheelDelta: number,
): number {
    // macOS accelerates the pixels of a notched wheel, so a slow notch is only about 4 of
    // them. Chrome still counts it as a whole notch in `wheelDelta`. Safari does not, and
    // its mouse events look the same as touchpad events
    if (
        e.deltaMode === WheelEvent.DOM_DELTA_PIXEL &&
        // A scripted event can have a `wheelDelta` that is a copy of the pixel delta, with
        // the wrong sign
        wheelDelta * delta > 0 &&
        // `wheelDelta` is an integer, so the ratio is not exact
        Math.abs(wheelDelta - delta * TOUCHPAD_WHEEL_DELTA_PER_PIXEL) > 1
    ) {
        return wheelDelta
    }
    // The multiplication comes first. Dividing first turns a whole notch into a fraction
    // and leaves a later notch one unit short
    return (delta * UNITS_PER_NOTCH) / perNotch
}

export class DesktopWheel {
    // The fraction of a unit that is not sent yet. A touchpad reports less than one unit
    // per event
    private pending = { x: 0, y: 0 }

    rotations(e: WheelEvent): WheelRotation[] {
        // Firefox reports lines only if `deltaMode` is read before the deltas
        const perNotch = deltaPerNotch(e)
        const { wheelDeltaX = 0, wheelDeltaY = 0 } = e as LegacyWheelDeltas
        const up = toRotation(e, -e.deltaY, perNotch, wheelDeltaY)
        const right = toRotation(e, e.deltaX, perNotch, -wheelDeltaX)
        return [
            { vertical: true, rotation: this.take('y', up) },
            { vertical: false, rotation: this.take('x', right) },
        ].filter(r => r.rotation !== 0)
    }

    private take(axis: 'x' | 'y', rotation: number): number {
        const total = this.pending[axis] + rotation
        const whole = Math.trunc(total)
        this.pending[axis] = total - whole
        // The server drops a message whose rotation does not fit in 16 bits
        return Math.max(-0x8000, Math.min(0x7fff, whole))
    }
}
