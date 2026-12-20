// Pragmatic DOM typing for this experiment: getElementById returns `any`,
// because app.js uses the same id for inputs, textareas, selects and
// checkboxes, and the experiment focuses on catching wrong data flow rather
// than DOM member names.
export {};

declare global {
  interface Document {
    getElementById(elementId: string): any;
  }
}
