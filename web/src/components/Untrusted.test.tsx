import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Untrusted, UntrustedJson } from "./Untrusted";

describe("Untrusted", () => {
  it("renders markup as text", () => {
    const { container } = render(
      <Untrusted text={'<img src=x onerror="alert(1)"><script>alert(2)</script>'} />,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<script>alert(2)</script>");
  });

  it("shows hidden characters as their codes", () => {
    render(<Untrusted text={"safe‮txt.exe​"} />);
    const marks = screen.getAllByTitle(/hidden character/);
    expect(marks.map((m) => m.textContent)).toEqual(["⟨U+202E⟩", "⟨U+200B⟩"]);
    expect(document.body.textContent).not.toContain("‮");
  });

  it("isolates bidirectional text from what surrounds it", () => {
    const { container } = render(<Untrusted text="שלום" oneLine />);
    expect(container.querySelector(".untrusted")).toHaveClass("one-line");
  });

  it("pretty-prints JSON bodies without hidden characters", () => {
    const { container } = render(
      <UntrustedJson value={{ title: "fix⁦ it", steps: ["<b>bold</b>"] }} />,
    );
    expect(container.querySelector("b")).toBeNull();
    expect(container.textContent).toContain("⟨U+2066⟩");
    expect(container.textContent).not.toContain("⁦");
  });
});
