import Image from "next/image";

const MARK_SIZE = 144;

/**
 * Lockup: the honey-pot "S" mark plus the name and tagline. The name is HTML
 * text so it keeps the triple-e spelling and follows the color scheme. The
 * light asset is dark ink for the default light chrome; the dark asset is
 * light ink and is shown only when the OS prefers a dark scheme.
 */
export function BrandMark() {
  return (
    <span className="flex items-center gap-2.5">
      <Image
        src="/brand/sweeetpot-mark-light.png"
        alt=""
        width={MARK_SIZE}
        height={MARK_SIZE}
        priority
        className="h-9 w-9 shrink-0 lg:h-10 lg:w-10 dark:hidden"
      />
      <Image
        src="/brand/sweeetpot-mark-dark.png"
        alt=""
        width={MARK_SIZE}
        height={MARK_SIZE}
        priority
        className="hidden h-9 w-9 shrink-0 lg:h-10 lg:w-10 dark:block"
      />
      <span className="flex flex-col leading-none">
        <span
          translate="no"
          className="text-[1.35rem] font-extrabold tracking-tight text-slate-900 lg:text-2xl dark:text-slate-100"
        >
          Sweeetpot
        </span>
        <span className="mt-1 text-[0.6rem] font-semibold uppercase tracking-[0.2em] text-slate-500 dark:text-slate-400">
          Threat Observatory
        </span>
      </span>
    </span>
  );
}
