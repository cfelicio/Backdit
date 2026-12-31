export function Pagination({
    page,
    totalPages,
    onPageChange,
}: {
    page: number;
    totalPages: number;
    onPageChange: (page: number) => void;
}) {
    const getPageNumbers = () => {
        const pages: (number | 'ellipsis-start' | 'ellipsis-end')[] = [];
        if (totalPages <= 7) {
            for (let i = 1; i <= totalPages; i++) pages.push(i);
        } else {
            pages.push(1, 2);
            if (page > 4) pages.push('ellipsis-start');
            for (let i = Math.max(3, page - 1); i <= Math.min(totalPages - 2, page + 1); i++) {
                if (!pages.includes(i)) pages.push(i);
            }
            if (page < totalPages - 3) pages.push('ellipsis-end');
            if (!pages.includes(totalPages - 1)) pages.push(totalPages - 1);
            if (!pages.includes(totalPages)) pages.push(totalPages);
        }
        return pages;
    };

    return (
        <div className="flex items-center justify-center gap-1 mt-4">
            <button
                type="button"
                onClick={() => onPageChange(page - 1)}
                disabled={page <= 1}
                className="btn btn-ghost disabled:opacity-30"
            >
                ←
            </button>
            {getPageNumbers().map((p) =>
                p === 'ellipsis-start' || p === 'ellipsis-end' ? (
                    <span key={p} className="px-2 text-muted">...</span>
                ) : (
                    <button
                        type="button"
                        key={p}
                        onClick={() => onPageChange(p)}
                        className={`btn ${p === page ? 'btn-primary' : 'btn-ghost'}`}
                    >
                        {p}
                    </button>
                )
            )}
            <button
                type="button"
                onClick={() => onPageChange(page + 1)}
                disabled={page >= totalPages}
                className="btn btn-ghost disabled:opacity-30"
            >
                →
            </button>
        </div>
    );
}
