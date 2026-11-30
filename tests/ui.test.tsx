// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, test } from 'vitest';
import App from '../src/App';

afterEach(cleanup);

const verdict = () => screen.getByRole('status').textContent ?? '';

function clickButton(name: RegExp | string) {
  fireEvent.click(screen.getAllByRole('button', { name })[0]);
}

describe('UI smoke', () => {
  test('boots with a real, valid demo signature and all four stages passing', () => {
    render(<App />);
    expect(screen.getByRole('heading', { name: 'pqverify playground' })).toBeTruthy();
    expect(verdict()).toContain('VALID');
    expect(verdict()).not.toContain('INVALID');
    expect(screen.getAllByLabelText('pass')).toHaveLength(4);
  });

  test('editing the message without re-signing gives E_BOTH_INVALID, re-signing restores VALID', () => {
    render(<App />);
    const msg = screen.getByLabelText(/^Message/);
    fireEvent.change(msg, { target: { value: 'tampered' } });
    expect(verdict()).toContain('E_BOTH_INVALID');
    expect(screen.getByText(/Changed since the signature was made: message/)).toBeTruthy();
    clickButton(/Sign with demo key/);
    expect(verdict()).toContain('VALID');
    expect(verdict()).not.toContain('INVALID');
  });

  test('flipping a classical signature byte from the wire inspector is caught', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Flip bit 0 of signature byte 0' }));
    // Ed25519 R changes: either an encoding error or a failed classical equation, never VALID.
    expect(verdict()).toMatch(/E_CLASSICAL_SIG_ENCODING|E_CLASSICAL_INVALID/);
  });

  test('switching mode to prehash on a pure signature is rejected by both halves', () => {
    render(<App />);
    fireEvent.change(screen.getByLabelText('Mode'), { target: { value: 'prehash' } });
    expect(verdict()).toContain('E_BOTH_INVALID');
  });

  test('attack simulator: running all attacks matches every expected code', () => {
    render(<App />);
    act(() => clickButton(/Run all 22/));
    expect(screen.getByText('22/22 attacks produced the expected code')).toBeTruthy();
  });

  test('vector explorer lists all 79 published vectors and loads one into the workbench', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: '79 vectors' }));
    const table = screen.getByRole('table');
    expect(within(table).getAllByRole('row')).toHaveLength(80); // header + 79
    fireEvent.click(within(table).getByRole('button', { name: 'ed25519+ml-dsa-65/ed25519-small-order-r' }));
    expect(verdict()).toContain('E_CLASSICAL_SIG_ENCODING');
  });

  test("M' framing view loads the README known answer and confirms it", () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: "M' framing" }));
    clickButton('Load README known answer');
    expect(screen.getByText("M' and SHA-512(M') match the README known answer")).toBeTruthy();
    expect(screen.getByText('Prehash pitfall: the message is hashed twice')).toBeTruthy();
  });

  test('spec view lists exactly the 12 error codes', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Spec' }));
    expect(screen.getByRole('heading', { name: 'Error codes (12)' })).toBeTruthy();
    for (const code of ['E_SUITE', 'E_INPUT_TYPE', 'E_CLASSICAL_SIG_ENCODING', 'E_INTERNAL']) expect(screen.getAllByText(code).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/not been formally audited/).length).toBeGreaterThan(0);
  });
});
